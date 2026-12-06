// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Key-creation grants.
//!
//! A grant is an IdP-issued JWT (`aud = privasys-vault-keycreate`) presented in
//! [`crate::types::VaultRequest::CreateKey`]. It carries the key's owner, scope,
//! type, exportable flag and full policy, so a caller (an app TEE or CLI agent)
//! that holds the material but is not the owner can still create the key in a
//! single call. The caller cannot forge or alter the grant; the vault binds it
//! either to a holder-of-key `cnf`, or to a TEE the grant's own policy names
//! whose app-id (OID 3.6) equals the scope's. Either way the caller proves it:
//! the ingress server checks the handshake signature against the presented
//! certificate, and a TEE also presents evidence for that certificate's key on
//! this connection.

use std::string::String;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;

use enclave_os_common::modules::RequestContext;
use enclave_os_common::oids::APP_ID_OID_STR;

use crate::policy::tee_matches;
use crate::sha256;
use crate::types::{KeyCreator, KeyPolicy, KeyType, Principal};

/// Dedicated audience: distinguishes a key-creation grant from an access token.
pub const GRANT_AUDIENCE: &str = "privasys-vault-keycreate";

/// Holder-of-key confirmation: the base64url SHA-256 thumbprint of the caller's
/// RA-TLS leaf certificate (DER).
#[derive(Debug, Clone, Deserialize)]
pub struct Cnf {
    #[serde(rename = "x5t#S256")]
    pub x5t_s256: String,
}

/// Claims of a verified key-creation grant.
#[derive(Debug, Clone, Deserialize)]
pub struct KeyCreationGrant {
    pub iss: String,
    pub aud: String,
    /// The owner: the privasys.id `sub` that holds governance of the key.
    pub sub: String,
    /// Key namespace the grant authorises, e.g. `apps.privasys.org/<app-id>`
    /// or `users/<sub>`. The handle must fall under it.
    pub scope: String,
    pub key_type: KeyType,
    pub exportable: bool,
    pub policy: KeyPolicy,
    pub exp: u64,
    #[serde(default)]
    pub cnf: Option<Cnf>,
    /// The platform the grant was minted for: the platform audience of the
    /// control plane or person that asked privasys.id for it
    /// (`privasys-platform`, `privasys-platform-test`). A vault takes only a
    /// grant for the platform it serves, so a test control plane's grant never
    /// creates a key on a production vault. Required.
    #[serde(default)]
    pub platform: Option<String>,
}

/// A grant must name the platform this vault serves (its OIDC audience).
fn check_platform(grant_platform: Option<&str>, own: &str) -> Result<(), String> {
    match grant_platform {
        None | Some("") => Err("key-creation grant names no platform: it must name the platform it was minted for".into()),
        Some(p) if p == own => Ok(()),
        Some(p) => Err(format!("key-creation grant is for platform '{p}', and this vault serves '{own}'")),
    }
}

/// Verify a key-creation grant and bind it to the caller.
///
/// Verifies the JWT signature against the IdP JWKS, checks the issuer,
/// audience and expiry, then binds the grant to the caller (see [`bind_caller`]).
pub fn verify_grant(
    grant_jwt: &str,
    ctx: &RequestContext,
    now: u64,
) -> Result<(KeyCreationGrant, KeyCreator), String> {
    let cfg = enclave_os_common::oidc::global_oidc_config()
        .ok_or_else(|| "OIDC is not configured; cannot verify a key-creation grant".to_string())?;

    let grant: KeyCreationGrant =
        enclave_os_egress::jwks::verify_jwt_with_jwks(grant_jwt, &cfg.issuer, &cfg.jwks_uri)
            .map_err(|e| format!("key-creation grant verification failed: {e}"))?;

    if grant.iss != cfg.issuer {
        return Err(format!("grant issuer mismatch (got '{}')", grant.iss));
    }
    if grant.aud != GRANT_AUDIENCE {
        return Err(format!(
            "grant audience must be '{GRANT_AUDIENCE}' (got '{}')",
            grant.aud
        ));
    }
    if now >= grant.exp {
        return Err("key-creation grant has expired".into());
    }
    check_platform(grant.platform.as_deref(), &cfg.audience)?;

    let creator = bind_caller(&grant, ctx)?;

    Ok((grant, creator))
}

/// Bind the grant to the caller.
///
/// A grant is only as strong as this binding: whoever passes it creates the
/// key, with material of their choosing, under the grant's policy. Possession
/// of a certificate is not enough, since certificate bytes are not secret.
///
///   - **Holder-of-key** (`cnf`, e.g. an owner's CLI): the caller's certificate
///     thumbprint equals `cnf.x5t#S256`. The ingress server has verified the
///     handshake signature against that certificate's key, so the caller holds
///     the private key.
///   - **TEE**: the caller is a TEE that the grant's own policy names, proven by
///     evidence presented on this connection for this certificate's key, and the
///     certificate's app-id (OID 3.6) equals the scope's. These are the checks
///     export applies to the same policy later, so the TEE that will use the key
///     is the only one that can create it. The app-id is trustworthy once the
///     key is: the measured runtime is the only minter of its certificates.
fn bind_caller(grant: &KeyCreationGrant, ctx: &RequestContext) -> Result<KeyCreator, String> {
    let peer_der = ctx
        .peer_cert_der
        .as_deref()
        .ok_or_else(|| "key creation requires a mutual-RA-TLS peer certificate".to_string())?;

    if let Some(cnf) = &grant.cnf {
        let thumb = URL_SAFE_NO_PAD.encode(sha256(peer_der));
        if thumb == cnf.x5t_s256 {
            return Ok(KeyCreator::HolderOfKey {
                cnf: thumb,
                grant_sub: grant.sub.clone(),
                grant_platform: grant.platform.clone().unwrap_or_default(),
            });
        }
        return Err(
            "grant cnf (holder-of-key) does not match the caller's RA-TLS certificate".into(),
        );
    }

    // The certificate's app-id against the scope first: cheap, and it needs no
    // network. The certificate is only parsed here; the TEE check below is what
    // makes its claims trustworthy.
    let evidence = crate::quote::dissect_peer_cert(peer_der, &[])?;
    let caller_app_id = evidence
        .oid_claims
        .iter()
        .find(|(oid, _)| oid == APP_ID_OID_STR)
        .map(|(_, value)| value.clone())
        .ok_or_else(|| {
            "caller RA-TLS certificate has no app-id (OID 3.6) and the grant has no cnf binding"
                .to_string()
        })?;
    let scope_app_id = scope_app_id(&grant.scope).ok_or_else(|| {
        format!(
            "grant scope '{}' carries no app-id and the grant has no cnf binding",
            grant.scope
        )
    })?;
    // Case-insensitive is safe here, and not a way for two apps to share one
    // grant: an app-id is a UUID rendered as canonical lowercase hex
    // ([0-9a-f]{32}, AppIDHex in the runtime, the same encoding the IdP pins
    // roles to), so no two distinct app-ids differ only by case. Folding case
    // only tolerates a mis-cased grant scope naming the same single app.
    if !caller_app_id.eq_ignore_ascii_case(scope_app_id) {
        return Err(format!(
            "caller app-id {caller_app_id} does not match grant scope app-id {scope_app_id}"
        ));
    }

    if ctx.peer_evidence.is_none() {
        return Err("key creation under a TEE grant requires evidence on this connection".into());
    }
    let policy = crate::normalise_policy(grant.policy.clone());
    let named_tee = policy.principals.tees.iter().any(|p| match p {
        Principal::Tee(profile) => tee_matches(profile, peer_der, ctx.peer_evidence.as_ref()),
        _ => false,
    });
    if !named_tee {
        return Err("the caller is not a TEE the grant's policy names".into());
    }
    tee_creator(grant, &caller_app_id, &evidence.oid_claims, ctx)
}

/// The creator record of a TEE-bound creation, from the quote the caller
/// presented on this connection (already matched against a TEE of the
/// grant's policy) and its certificate's claims.
fn tee_creator(
    grant: &KeyCreationGrant,
    app_id: &str,
    oid_claims: &[(String, String)],
    ctx: &RequestContext,
) -> Result<KeyCreator, String> {
    let ev = ctx
        .peer_evidence
        .as_ref()
        .ok_or_else(|| "key creation under a TEE grant requires evidence on this connection".to_string())?;
    let id = crate::quote::parse_quote(&ev.quote).map_err(|e| format!("the caller's quote: {e}"))?;
    let workload_digest = oid_claims
        .iter()
        .find(|(oid, _)| oid == WORKLOAD_DIGEST_OID_STR)
        .map(|(_, v)| v.to_lowercase());
    Ok(KeyCreator::Tee {
        app_id: app_id.to_lowercase(),
        tee: ev.tee.to_lowercase(),
        measurement: id.measurement.to_lowercase(),
        rtmr1: id.rtmr1.map(|v| v.to_lowercase()),
        rtmr2: id.rtmr2.map(|v| v.to_lowercase()),
        workload_digest,
        grant_sub: grant.sub.clone(),
        grant_platform: grant.platform.clone().unwrap_or_default(),
    })
}

/// The workload image digest a TDX app's certificate carries.
const WORKLOAD_DIGEST_OID_STR: &str = "1.3.6.1.4.1.65230.4.2";

/// The app-id segment of an `apps.privasys.org/<app-id>` scope, or `None`.
fn scope_app_id(scope: &str) -> Option<&str> {
    scope.strip_prefix("apps.privasys.org/")
}

#[cfg(test)]
mod platform_tests {
    use super::check_platform;

    #[test]
    fn a_grant_is_taken_only_for_the_vaults_own_platform() {
        assert!(check_platform(Some("privasys-platform"), "privasys-platform").is_ok());
        assert!(check_platform(Some("privasys-platform-test"), "privasys-platform-test").is_ok());
        // A test control plane's grant on a production vault, and the reverse.
        let e = check_platform(Some("privasys-platform-test"), "privasys-platform").unwrap_err();
        assert!(e.contains("is for platform 'privasys-platform-test'"), "{e}");
        assert!(check_platform(Some("privasys-platform"), "privasys-platform-test").is_err());
        // A grant from before the claim, or an empty one, is refused.
        assert!(check_platform(None, "privasys-platform").unwrap_err().contains("names no platform"));
        assert!(check_platform(Some(""), "privasys-platform").is_err());
        // No prefix or case games.
        assert!(check_platform(Some("privasys-platform-testx"), "privasys-platform-test").is_err());
        assert!(check_platform(Some("Privasys-Platform"), "privasys-platform").is_err());
    }
}

#[cfg(test)]
mod creator_tests {
    use super::*;
    use crate::types::KeyCreator;

    fn grant(cnf: Option<&str>) -> KeyCreationGrant {
        serde_json::from_value(serde_json::json!({
            "iss": "https://privasys.id", "aud": GRANT_AUDIENCE, "sub": "alice",
            "scope": "users/alice", "key_type": "Aes256GcmKey", "exportable": false,
            "policy": {"version": 1, "principals": {"owner": {"Oidc": {"issuer": "https://privasys.id", "sub": "alice"}}}, "operations": []},
            "exp": 1, "platform": "privasys-platform-test",
            "cnf": cnf.map(|c| serde_json::json!({"x5t#S256": c}))
        }))
        .unwrap()
    }

    fn ctx_with_cert(der: &[u8]) -> RequestContext {
        RequestContext {
            peer_cert_der: Some(der.to_vec()),
            peer_evidence: None,
            attestation: "none".into(),
            oidc_claims: None,
            fido2_user: None,
            app_name: None,
            bearer: None,
        }
    }

    #[test]
    fn a_holder_of_key_creation_records_the_certificate_and_the_grant() {
        let der = b"a client certificate";
        let thumb = URL_SAFE_NO_PAD.encode(sha256(der));
        let c = bind_caller(&grant(Some(&thumb)), &ctx_with_cert(der)).unwrap();
        assert_eq!(
            c,
            KeyCreator::HolderOfKey {
                cnf: thumb,
                grant_sub: "alice".into(),
                grant_platform: "privasys-platform-test".into()
            }
        );
        // Another certificate: refused, and nothing is recorded.
        assert!(bind_caller(&grant(Some("other")), &ctx_with_cert(der)).is_err());
    }

    #[test]
    fn the_creator_keeps_its_stored_form() {
        let tee = KeyCreator::Tee {
            app_id: "ab".repeat(16),
            tee: "tdx".into(),
            measurement: "11".repeat(48),
            rtmr1: Some("22".repeat(48)),
            rtmr2: Some("33".repeat(48)),
            workload_digest: Some("44".repeat(32)),
            grant_sub: "alice".into(),
            grant_platform: "privasys-platform".into(),
        };
        let v = serde_json::to_value(&tee).unwrap();
        assert_eq!(v["kind"], "tee");
        assert_eq!(serde_json::from_value::<KeyCreator>(v.clone()).unwrap(), tee);
        let sgx = KeyCreator::Tee {
            app_id: "ab".repeat(16),
            tee: "sgx".into(),
            measurement: "11".repeat(32),
            rtmr1: None,
            rtmr2: None,
            workload_digest: None,
            grant_sub: "alice".into(),
            grant_platform: "privasys-platform".into(),
        };
        let s = serde_json::to_string(&sgx).unwrap();
        assert!(!s.contains("rtmr1") && !s.contains("workload_digest"), "{s}");
        let hok = serde_json::to_value(KeyCreator::HolderOfKey {
            cnf: "t".into(),
            grant_sub: "alice".into(),
            grant_platform: "privasys-platform".into(),
        })
        .unwrap();
        assert_eq!(hok["kind"], "holder_of_key");
        // An unknown field, or an unknown kind, is refused.
        let mut bad = v;
        bad["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<KeyCreator>(bad).is_err());
        assert!(serde_json::from_value::<KeyCreator>(serde_json::json!({"kind": "admin"})).is_err());
    }

    #[test]
    fn a_record_from_before_the_creator_still_reads() {
        // Stored records from earlier builds have neither field.
        let old = serde_json::json!({
            "handle": "users/alice/k", "key_type": "Aes256GcmKey", "exportable": false,
            "material": [1, 2, 3],
            "policy": {"version": 1, "principals": {"owner": {"Oidc": {"issuer": "https://privasys.id", "sub": "alice"}}}, "operations": []},
            "policy_version": 1, "created_at": 1, "expires_at": 2
        });
        let r: crate::types::KeyRecord = serde_json::from_value(old).unwrap();
        assert!(r.creator.is_none() && r.carried_from.is_none());
    }
}
