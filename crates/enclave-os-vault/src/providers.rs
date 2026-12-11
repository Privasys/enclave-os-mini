// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Providers on a key (wire formats §15.2, §15.3): a key names the providers
//! it trusts, each an issuer plus an audience, and the vault verifies a bearer
//! against the provider a principal names. The vault's default provider (the
//! one the core verifies, `ctx.oidc_claims`) stays for keys without providers
//! and for the platform.

use std::collections::BTreeMap;
use std::string::{String, ToString};
use std::vec::Vec;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::types::{KeyPolicy, ProviderEntry};

/// Most providers a key may name.
pub const MAX_PROVIDERS: usize = 8;

/// Clock skew allowed on `exp` and `nbf`.
pub const SKEW_SECS: u64 = 60;

/// What the vault takes from a token verified for one provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderCaller {
    pub sub: String,
    pub roles: Vec<String>,
    pub amr: Vec<String>,
    pub iat: u64,
    pub exp: u64,
    pub vault_op: Option<String>,
    pub nonce: Option<String>,
}

impl ProviderCaller {
    pub fn has_roles(&self, required: &[String]) -> bool {
        required.iter().all(|r| self.roles.iter().any(|x| x == r))
    }
}

/// The checks on a token's decoded claims for provider `p` (signature already
/// verified): exact `iss`, `aud` equal to or containing `p.aud`, `exp`
/// required, `nbf` honoured, both with [`SKEW_SECS`]; the subject from
/// `p.subject_claim`, roles verbatim from `p.roles_claim`. Pure, so it is
/// tested on the host.
pub fn check_claims(claims: &serde_json::Value, p: &ProviderEntry, now: u64) -> Result<ProviderCaller, String> {
    let iss = claims.get("iss").and_then(|v| v.as_str()).ok_or("token has no iss")?;
    if iss != p.iss {
        return Err(format!("token issuer {iss:?} is not this provider's {:?}", p.iss));
    }
    let aud_ok = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => s == &p.aud,
        Some(serde_json::Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(p.aud.as_str())),
        _ => false,
    };
    if !aud_ok {
        return Err(format!("token audience does not contain {:?}", p.aud));
    }
    let exp = claims.get("exp").and_then(|v| v.as_u64()).ok_or("token has no exp")?;
    if now > exp.saturating_add(SKEW_SECS) {
        return Err("token expired".into());
    }
    if let Some(nbf) = claims.get("nbf").and_then(|v| v.as_u64()) {
        if now.saturating_add(SKEW_SECS) < nbf {
            return Err("token not yet valid".into());
        }
    }
    let sub = claims
        .get(&p.subject_claim)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("token has no {:?} subject", p.subject_claim))?
        .to_string();
    let strings = |name: &str| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        match claims.get(name) {
            Some(serde_json::Value::Array(a)) => {
                for s in a.iter().filter_map(|v| v.as_str()) {
                    if !out.iter().any(|x| x == s) {
                        out.push(s.to_string());
                    }
                }
            }
            Some(serde_json::Value::String(s)) => out.push(s.clone()),
            _ => {}
        }
        out
    };
    Ok(ProviderCaller {
        sub,
        roles: strings(&p.roles_claim),
        amr: strings("amr"),
        iat: claims.get("iat").and_then(|v| v.as_u64()).unwrap_or(0),
        exp,
        vault_op: claims.get("vault_op").and_then(|v| v.as_str()).map(|s| s.to_string()),
        nonce: claims.get("nonce").and_then(|v| v.as_str()).map(|s| s.to_string()),
    })
}

/// `iss` and `aud` a JWT claims, read WITHOUT verifying anything: only to
/// choose which of a key's providers to verify it against.
pub fn unverified_iss_aud(token: &str) -> Option<(String, Vec<String>)> {
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let iss = v.get("iss")?.as_str()?.to_string();
    let aud = match v.get("aud") {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect(),
        _ => Vec::new(),
    };
    Some((iss, aud))
}

/// The signature check and decode. In the enclave: the provider's key set,
/// fetched and cached by the egress JWKS fetcher (ES256 and RS256). In tests:
/// the stand-in below.
#[cfg_attr(test, allow(unused_variables))]
fn verify_signature(token: &str, p: &ProviderEntry) -> Result<serde_json::Value, String> {
    #[cfg(test)]
    {
        if let Some(v) = test_tokens::lookup(token) {
            return Ok(v);
        }
        return Err("test: unknown token".into());
    }
    #[cfg(not(test))]
    {
        enclave_os_egress::jwks::verify_jwt_signature(token, &p.iss, p.jwks_uri.as_deref().unwrap_or(""))
    }
}

/// Verify `token` for provider `p`: signature, then [`check_claims`].
pub fn verify(token: &str, p: &ProviderEntry) -> Result<ProviderCaller, String> {
    let now = crate::now_secs().ok_or_else(|| crate::NO_TRUSTED_TIME.to_string())?;
    let claims = verify_signature(token, p)?;
    check_claims(&claims, p, now)
}

/// The bearer verified for each of the key's providers it claims to be for:
/// index to caller. A provider whose `iss` and `aud` the token does not claim
/// is not tried; one it claims but fails is absent.
pub fn callers(policy: &KeyPolicy, bearer: Option<&str>) -> BTreeMap<u32, ProviderCaller> {
    let mut out = BTreeMap::new();
    let Some(token) = bearer else { return out };
    if policy.providers.is_empty() {
        return out;
    }
    let Some((iss, aud)) = unverified_iss_aud(token) else { return out };
    for (i, p) in policy.providers.iter().enumerate() {
        if p.iss != iss || !aud.iter().any(|a| a == &p.aud) {
            continue;
        }
        if let Ok(c) = verify(token, p) {
            out.insert(i as u32, c);
        }
    }
    out
}

/// Advertised in a member's identity: it honours a key's own providers (wire
/// formats §15.2), verifying a provider-indexed principal's token with that
/// provider, not the vault's default.
pub const CAPABILITY_PROVIDERS: &str = "providers-v1";

/// Write-time checks on a policy's providers (wire formats §15.2).
pub fn check_providers(policy: &KeyPolicy) -> Result<(), String> {
    if policy.providers.len() > MAX_PROVIDERS {
        return Err(format!("a key names at most {MAX_PROVIDERS} providers"));
    }
    for (i, p) in policy.providers.iter().enumerate() {
        if !p.iss.starts_with("https://") || p.iss.len() <= "https://".len() {
            return Err(format!("provider {i}: iss must be an https URL"));
        }
        if p.aud.is_empty() {
            return Err(format!("provider {i}: aud is empty"));
        }
        if p.subject_claim.is_empty() || p.roles_claim.is_empty() {
            return Err(format!("provider {i}: subject_claim and roles_claim name a claim"));
        }
        if let Some(u) = &p.jwks_uri {
            if !u.starts_with("https://") {
                return Err(format!("provider {i}: jwks_uri must be an https URL"));
            }
        }
        if p.attested.is_some() {
            return Err(format!("provider {i}: attested providers are not supported yet (sub-step 2c)"));
        }
        if p.verification != "standard" {
            return Err(format!("provider {i}: verification must be \"standard\" for a plain provider"));
        }
        let same = policy.providers[..i].iter().any(|q| q.iss == p.iss && q.aud == p.aud);
        if same {
            return Err(format!("provider {i}: the same issuer and audience are named twice"));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_tokens {
    //! Test stand-in for the provider's key set: a token string maps to the
    //! claims a valid signature would have carried. Claim checks still run.
    use std::collections::HashMap;
    use std::sync::Mutex;

    static TOKENS: Mutex<Option<HashMap<String, serde_json::Value>>> = Mutex::new(None);

    /// Register `claims` and return a JWT-shaped token carrying them.
    pub fn issue(claims: serde_json::Value) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let token = format!(
            "{}.{}.sig{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"t"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string()),
            TOKENS.lock().unwrap().get_or_insert_with(HashMap::new).len()
        );
        TOKENS.lock().unwrap().get_or_insert_with(HashMap::new).insert(token.clone(), claims);
        token
    }

    pub fn lookup(token: &str) -> Option<serde_json::Value> {
        TOKENS.lock().unwrap().as_ref().and_then(|m| m.get(token).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entra() -> ProviderEntry {
        serde_json::from_value(json!({
            "iss": "https://login.microsoftonline.com/t/v2.0",
            "aud": "client-1",
            "subject_claim": "oid",
            "roles_claim": "roles"
        }))
        .unwrap()
    }

    fn claims() -> serde_json::Value {
        json!({
            "iss": "https://login.microsoftonline.com/t/v2.0",
            "aud": "client-1",
            "sub": "pairwise-per-app",
            "oid": "person-1",
            "roles": ["Vault.Approver", "Vault.Approver", "Other"],
            "exp": 2_000,
            "nbf": 900,
            "iat": 900
        })
    }

    #[test]
    fn a_good_token_gives_the_subject_and_roles_the_entry_names() {
        let c = check_claims(&claims(), &entra(), 1_000).unwrap();
        assert_eq!(c.sub, "person-1");
        assert_eq!(c.roles, vec!["Vault.Approver".to_string(), "Other".to_string()]);
        assert!(c.has_roles(&["Vault.Approver".into()]));
        assert!(!c.has_roles(&["Vault.Admin".into()]));
    }

    #[test]
    fn issuer_audience_and_dates_are_checked() {
        let p = entra();
        let mut c = claims();
        c["iss"] = json!("https://login.microsoftonline.com/t/v2.0/");
        assert!(check_claims(&c, &p, 1_000).unwrap_err().contains("issuer"));
        let mut c = claims();
        c["aud"] = json!(["other", "client-1"]);
        assert!(check_claims(&c, &p, 1_000).is_ok());
        c["aud"] = json!("other");
        assert!(check_claims(&c, &p, 1_000).unwrap_err().contains("audience"));
        let mut c = claims();
        c.as_object_mut().unwrap().remove("exp");
        assert!(check_claims(&c, &p, 1_000).unwrap_err().contains("exp"));
        assert!(check_claims(&claims(), &p, 2_000 + SKEW_SECS).is_ok());
        assert!(check_claims(&claims(), &p, 2_001 + SKEW_SECS).unwrap_err().contains("expired"));
        assert!(check_claims(&claims(), &p, 900 - SKEW_SECS).is_ok());
        assert!(check_claims(&claims(), &p, 899 - SKEW_SECS).unwrap_err().contains("not yet"));
    }

    #[test]
    fn the_subject_comes_only_from_the_named_claim() {
        let mut c = claims();
        c.as_object_mut().unwrap().remove("oid");
        assert!(check_claims(&c, &entra(), 1_000).unwrap_err().contains("\"oid\""));
        let mut p = entra();
        p.subject_claim = "sub".into();
        assert_eq!(check_claims(&claims(), &p, 1_000).unwrap().sub, "pairwise-per-app");
    }

    #[test]
    fn unverified_iss_aud_reads_the_payload() {
        let t = test_tokens::issue(json!({"iss": "https://a", "aud": ["x", "y"]}));
        assert_eq!(unverified_iss_aud(&t), Some(("https://a".into(), vec!["x".into(), "y".into()])));
        assert_eq!(unverified_iss_aud("not-a-jwt"), None);
    }

    #[test]
    fn providers_are_checked_when_written() {
        let mut policy: KeyPolicy = serde_json::from_value(json!({
            "version": 1,
            "principals": {"owner": {"Oidc": {"issuer": "", "sub": "s", "provider": 0}}},
            "operations": [],
            "providers": [entra()]
        }))
        .unwrap();
        assert!(check_providers(&policy).is_ok());
        policy.providers.push(entra());
        assert!(check_providers(&policy).unwrap_err().contains("twice"));
        policy.providers.pop();
        policy.providers[0].iss = "http://login".into();
        assert!(check_providers(&policy).unwrap_err().contains("https"));
        policy.providers[0] = entra();
        policy.providers[0].attested = Some("x".into());
        assert!(check_providers(&policy).unwrap_err().contains("2c"));
        policy.providers = (0..9)
            .map(|i| {
                let mut p = entra();
                p.aud = format!("c{i}");
                p
            })
            .collect();
        assert!(check_providers(&policy).unwrap_err().contains("at most"));
    }
}
