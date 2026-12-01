// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The `Approvals` condition with its three proofs (wire formats §13.4,
//! §15.4): `Holder` (a pinned phone), `Relayed` (a token from a provider that
//! binds the operation) and `Credential` (a pinned passkey or security key),
//! and the enrolment of a credential (§15.5).

use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use enclave_os_common::modules::RequestContext;

use crate::policy::OpBinding;
use crate::providers::ProviderCaller;
use crate::types::{
    ApprovalEntry, ApprovalProof, CredentialPrincipal, Enrolment, KeyPolicy, Principal, PrincipalRef,
    ProviderEntry, WebAuthnAssertion,
};

/// How old a relayed approval's token may be.
pub const RELAYED_FRESH_SECS: u64 = 300;

/// How old a provider's vouching token at enrolment may be.
pub const VOUCH_FRESH_SECS: u64 = 300;

/// The domain line of the text a new credential signs when it is pinned.
pub const ENROL_DOMAIN: &str = "privasys-vault-enrol/v1";

/// The principal a person slot names, if the slot exists.
pub(crate) fn slot(policy: &KeyPolicy, r: PrincipalRef) -> Option<&Principal> {
    match r {
        PrincipalRef::Owner => Some(&policy.principals.owner),
        PrincipalRef::Manager(i) => policy.principals.managers.get(i as usize),
        PrincipalRef::Auditor(i) => policy.principals.auditors.get(i as usize),
        PrincipalRef::Tee(_) | PrincipalRef::AnyTee => None,
    }
}

/// The vault's default provider as an entry: the one the core verifies, used
/// by principals in the legacy form (no `provider`). It binds: it is
/// privasys.id on every Privasys constellation.
pub(crate) fn default_provider() -> Option<ProviderEntry> {
    let c = enclave_os_common::oidc::global_oidc_config()?;
    Some(ProviderEntry {
        iss: c.issuer.clone(),
        aud: c.audience.clone(),
        subject_claim: "sub".into(),
        roles_claim: c.role_claim.clone(),
        jwks_uri: if c.jwks_uri.is_empty() { None } else { Some(c.jwks_uri.clone()) },
        binds: true,
        attested: None,
        verification: "standard".into(),
        wallet_copy: true,
    })
}

/// The provider an `Oidc` slot is at, and its index on the approver line.
fn slot_provider(policy: &KeyPolicy, provider: Option<u32>) -> Result<(u32, ProviderEntry), String> {
    match provider {
        Some(i) => policy
            .providers
            .get(i as usize)
            .cloned()
            .map(|p| (i, p))
            .ok_or_else(|| format!("provider {i} is not one of the key's providers")),
        None => default_provider().map(|p| (0, p)).ok_or_else(|| "no default provider".to_string()),
    }
}

/// Whether a slot can give a consent (wire formats §15.2, §15.4): a holder, a
/// credential, or an `Oidc` principal whose provider binds.
pub(crate) fn slot_can_consent(policy: &KeyPolicy, p: &Principal) -> bool {
    match p {
        Principal::Holder { .. } | Principal::Credential(_) => true,
        Principal::Oidc { provider: Some(i), .. } => policy.providers.get(*i as usize).is_some_and(|e| e.binds),
        Principal::Oidc { provider: None, .. } => true,
        Principal::Tee(_) => false,
    }
}

/// Who proposed the operation, as (issuer, audience, subject) per provider
/// the bearer verified for: a proof by the same person is not counted when a
/// rule asks for approvers distinct from the proposer.
fn proposer_identities(policy: &KeyPolicy, ctx: &RequestContext) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    if let (Some(c), Some(d)) = (ctx.oidc_claims.as_ref(), default_provider()) {
        out.push((d.iss, d.aud, c.sub.clone()));
    }
    for (i, c) in crate::providers::callers(policy, ctx.bearer.as_deref()) {
        if let Some(p) = policy.providers.get(i as usize) {
            out.push((p.iss.clone(), p.aud.clone(), c.sub));
        }
    }
    out
}

/// Check an `Approvals` condition against the proofs the request carries.
/// Each valid proof for a slot in `from` counts once; the condition holds when
/// at least `min_distinct` slots have one. Each counted proof is spent.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_approvals(
    policy: &KeyPolicy,
    from: &[PrincipalRef],
    min_distinct: u32,
    distinct_from_proposer: bool,
    handle: &str,
    op_binding: Option<&OpBinding>,
    ctx: &RequestContext,
    now: u64,
) -> Result<(), String> {
    let binding = op_binding.ok_or("Approvals: this operation carries no binding")?;
    let v2 = binding.v2.as_ref().ok_or("Approvals: this operation has no binding v2 form")?;
    let members = v2.members.as_ref().ok_or("Approvals: the request must name its members")?;
    let target = v2.target.as_ref().map_err(|e| format!("Approvals: {e}"))?;
    let (_, own, _) = crate::v2::own_identity()?;
    crate::v2::check_members(members, &own)?;

    let proposer_slot = crate::policy::resolve_caller(policy, ctx).map(|(r, _)| r);
    let proposer = if distinct_from_proposer { proposer_identities(policy, ctx) } else { Vec::new() };
    let text_for = |approver: &str, head: &str, nonce: &str, exp: u64| {
        crate::v2::binding_v2_text(members, v2.op, handle, target, binding.policy_version, approver, head, nonce, exp)
    };

    let mut counted: Vec<PrincipalRef> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    for entry in &v2.approvals {
        if counted.contains(&entry.approver) {
            continue;
        }
        if !from.contains(&entry.approver) {
            reasons.push(format!("{:?}: not an approver of this rule", entry.approver));
            continue;
        }
        if distinct_from_proposer && proposer_slot == Some(entry.approver) {
            reasons.push(format!("{:?}: the proposer's own approval does not count here", entry.approver));
            continue;
        }
        let checked = check_one(policy, entry, v2.op, handle, target, &proposer, &text_for, now);
        match checked {
            Ok(()) => counted.push(entry.approver),
            Err(e) => reasons.push(format!("{:?}: {e}", entry.approver)),
        }
        if counted.len() >= min_distinct as usize {
            return Ok(());
        }
    }
    Err(format!(
        "Approvals: {} of {} approvals{}",
        counted.len(),
        min_distinct,
        if reasons.is_empty() { String::new() } else { format!(" ({})", reasons.join("; ")) }
    ))
}

#[allow(clippy::too_many_arguments)]
fn check_one(
    policy: &KeyPolicy,
    entry: &ApprovalEntry,
    op: &str,
    handle: &str,
    target: &str,
    proposer: &[(String, String, String)],
    text_for: &dyn Fn(&str, &str, &str, u64) -> String,
    now: u64,
) -> Result<(), String> {
    for (name, value) in [("handle", handle), ("target", target)] {
        crate::v2::check_line(name, value)?;
    }
    let in_window = |exp: u64| now <= exp && exp <= now.saturating_add(crate::v2::max_lifetime(op));
    let nonce_ok = |n: &str| matches!(URL_SAFE_NO_PAD.decode(n), Ok(b) if b.len() == 16);
    match (slot(policy, entry.approver), &entry.proof) {
        (Some(Principal::Holder { holder_id }), ApprovalProof::Holder(p)) => {
            if !in_window(p.exp) {
                return Err("approval expiry out of range".into());
            }
            if !nonce_ok(&p.nonce) {
                return Err("nonce is not 16 bytes, base64url".into());
            }
            crate::v2::check_line("holder_head", &p.holder_head)?;
            crate::v2::check_line("nonce", &p.nonce)?;
            // The tail it carries first, so a vault that is behind learns the head.
            let record = crate::holder::put(holder_id, &p.statements)?;
            let text = text_for(holder_id, &p.holder_head, &p.nonce, p.exp);
            record.verify_approval(&p.device_id, &p.holder_head, &text, &p.signature)?;
            spend(&text, p.exp, now)
        }
        (Some(Principal::Oidc { provider, sub, required_roles, .. }), ApprovalProof::Relayed { token }) => {
            let (index, entry_p) = slot_provider(policy, *provider)?;
            if !entry_p.binds {
                return Err("this provider does not bind operations: its people approve with a pinned credential".into());
            }
            let c = crate::providers::verify(token, &entry_p)?;
            check_relayed(&c, sub, required_roles, now)?;
            if proposer.iter().any(|(i, a, s)| i == &entry_p.iss && a == &entry_p.aud && s == &c.sub) {
                return Err("the proposer's own approval does not count here".into());
            }
            let nonce = c.nonce.as_deref().ok_or("the token has no nonce")?;
            if !in_window(c.exp) {
                return Err("approval expiry out of range".into());
            }
            let approver = format!("oidc:{index}:{}", c.sub);
            crate::v2::check_line("approver", &approver)?;
            crate::v2::check_line("nonce", nonce)?;
            let text = text_for(&approver, "-", nonce, c.exp);
            if c.vault_op.as_deref() != Some(crate::v2::vault_op_v2(&text).as_str()) {
                return Err("the token's vault_op does not bind this operation".into());
            }
            spend(&text, c.exp, now)
        }
        (Some(Principal::Credential(cred)), ApprovalProof::Credential(p)) => {
            if p.credential_id != cred.credential_id {
                return Err("the proof is from another credential".into());
            }
            if !in_window(p.exp) {
                return Err("approval expiry out of range".into());
            }
            if !nonce_ok(&p.nonce) {
                return Err("nonce is not 16 bytes, base64url".into());
            }
            crate::v2::check_line("nonce", &p.nonce)?;
            let approver = format!("credential:{}", cred.credential_id);
            crate::v2::check_line("approver", &approver)?;
            let text = text_for(&approver, "-", &p.nonce, p.exp);
            verify_assertion(cred, &p.assertion, &text)?;
            spend(&text, p.exp, now)
        }
        (None, _) => Err("no such person slot".into()),
        (Some(_), _) => Err("the proof is not of the kind this slot gives".into()),
    }
}

/// The checks on a relayed approval's token beyond its signature and dates:
/// the slot's subject and roles, a passkey, and freshness.
pub(crate) fn check_relayed(c: &ProviderCaller, sub: &str, required_roles: &[String], now: u64) -> Result<(), String> {
    if !crate::policy::subject_matches(sub, required_roles, &c.sub, |r| c.has_roles(r)) {
        return Err("the token is not this approver's".into());
    }
    if !c.amr.iter().any(|m| m.eq_ignore_ascii_case("webauthn")) {
        return Err("the token does not show a passkey (amr webauthn)".into());
    }
    if c.iat == 0 || now.saturating_sub(c.iat) > RELAYED_FRESH_SECS {
        return Err(format!("the token is older than {RELAYED_FRESH_SECS} s"));
    }
    Ok(())
}

fn spend(text: &str, exp: u64, now: u64) -> Result<(), String> {
    if crate::v2::spend_binding(text, exp, now) {
        Ok(())
    } else {
        Err("this approval was already used".into())
    }
}

// ---------------------------------------------------------------------------
//  WebAuthn assertions by a pinned credential (§15.4 checks 2 to 4)
// ---------------------------------------------------------------------------

/// Verify `a`, an assertion by `cred` whose challenge must be `b64u(H(text))`.
pub fn verify_assertion(cred: &CredentialPrincipal, a: &WebAuthnAssertion, text: &str) -> Result<(), String> {
    let client_data = URL_SAFE_NO_PAD
        .decode(a.client_data_json.trim_end_matches('='))
        .map_err(|_| "client_data_json is not base64url")?;
    let auth_data = URL_SAFE_NO_PAD
        .decode(a.authenticator_data.trim_end_matches('='))
        .map_err(|_| "authenticator_data is not base64url")?;
    let sig = URL_SAFE_NO_PAD
        .decode(a.signature.trim_end_matches('='))
        .map_err(|_| "signature is not base64url")?;

    let cd: serde_json::Value = serde_json::from_slice(&client_data).map_err(|_| "client_data_json is not JSON")?;
    if cd.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return Err("client data type is not webauthn.get".into());
    }
    let want = URL_SAFE_NO_PAD.encode(crate::sha256(text.as_bytes()));
    if cd.get("challenge").and_then(|v| v.as_str()) != Some(want.as_str()) {
        return Err("the challenge is not this operation's".into());
    }
    let origin = cd.get("origin").and_then(|v| v.as_str()).unwrap_or("");
    if !cred.origins.iter().any(|o| o == origin) {
        return Err(format!("origin {origin:?} is not an approval page this credential is pinned to"));
    }
    if cd.get("crossOrigin").and_then(|v| v.as_bool()) == Some(true) {
        return Err("a cross-origin assertion is refused".into());
    }

    if auth_data.len() < 37 {
        return Err("authenticator data is too short".into());
    }
    if auth_data[..32] != crate::sha256(cred.rp_id.as_bytes())[..] {
        return Err("the assertion is for another relying party".into());
    }
    let flags = auth_data[32];
    if flags & 0x01 == 0 {
        return Err("user presence (UP) is not set".into());
    }
    if flags & 0x04 == 0 {
        return Err("user verification (UV) is not set".into());
    }

    let mut signed = auth_data.clone();
    signed.extend_from_slice(&crate::sha256(&client_data));
    let key = cose_key(&cred.public_key)?;
    key.verify(&signed, &sig)
}

/// A pinned credential's public key.
pub enum CoseKey {
    /// SEC1 uncompressed P-256 point.
    Es256(Vec<u8>),
    /// Raw Ed25519 public key.
    EdDsa(Vec<u8>),
}

impl CoseKey {
    fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), String> {
        let (alg, key): (&dyn ring::signature::VerificationAlgorithm, &[u8]) = match self {
            CoseKey::Es256(k) => (&ring::signature::ECDSA_P256_SHA256_ASN1, k),
            CoseKey::EdDsa(k) => (&ring::signature::ED25519, k),
        };
        ring::signature::UnparsedPublicKey::new(alg, key)
            .verify(msg, sig)
            .map_err(|_| "the credential's signature does not verify".to_string())
    }
}

/// Parse a COSE key (base64url CBOR map), ES256 (kty 2, alg -7, crv 1) or
/// EdDSA (kty 1, alg -8, crv 6). Nothing else is accepted.
pub fn cose_key(b64: &str) -> Result<CoseKey, String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64.trim_end_matches('='))
        .map_err(|_| "public_key is not base64url")?;
    let mut r = Cbor { b: &bytes, i: 0 };
    let n = r.map_len()?;
    let (mut kty, mut alg, mut crv) = (None, None, None);
    let (mut x, mut y): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
    for _ in 0..n {
        let k = r.int()?;
        match k {
            1 => kty = Some(r.int()?),
            3 => alg = Some(r.int()?),
            -1 => crv = Some(r.int()?),
            -2 => x = Some(r.bytes()?),
            -3 => y = Some(r.bytes()?),
            _ => r.skip()?,
        }
    }
    if r.i != bytes.len() {
        return Err("COSE key has trailing bytes".into());
    }
    match (kty, alg, crv) {
        (Some(2), Some(-7), Some(1)) => {
            let (x, y) = (x.ok_or("COSE key has no x")?, y.ok_or("COSE key has no y")?);
            if x.len() != 32 || y.len() != 32 {
                return Err("COSE P-256 coordinates are not 32 bytes".into());
            }
            let mut p = Vec::with_capacity(65);
            p.push(4);
            p.extend_from_slice(&x);
            p.extend_from_slice(&y);
            Ok(CoseKey::Es256(p))
        }
        (Some(1), Some(-8), Some(6)) => {
            let x = x.ok_or("COSE key has no x")?;
            if x.len() != 32 {
                return Err("COSE Ed25519 key is not 32 bytes".into());
            }
            Ok(CoseKey::EdDsa(x))
        }
        _ => Err("COSE key is not ES256 (P-256) or EdDSA (Ed25519)".into()),
    }
}

/// Just enough CBOR for a COSE key: definite-length maps, integers, byte
/// strings, text strings (skipped).
struct Cbor<'a> {
    b: &'a [u8],
    i: usize,
}

impl Cbor<'_> {
    fn head(&mut self) -> Result<(u8, u64), String> {
        let first = *self.b.get(self.i).ok_or("COSE key is truncated")?;
        self.i += 1;
        let (major, info) = (first >> 5, first & 0x1f);
        let n = match info {
            0..=23 => info as u64,
            24..=27 => {
                let len = 1usize << (info - 24);
                let bytes = self.b.get(self.i..self.i + len).ok_or("COSE key is truncated")?;
                self.i += len;
                bytes.iter().fold(0u64, |a, &x| (a << 8) | x as u64)
            }
            _ => return Err("COSE key uses an indefinite or reserved CBOR length".into()),
        };
        Ok((major, n))
    }
    fn map_len(&mut self) -> Result<u64, String> {
        match self.head()? {
            (5, n) if n <= 16 => Ok(n),
            _ => Err("COSE key is not a small CBOR map".into()),
        }
    }
    fn int(&mut self) -> Result<i64, String> {
        match self.head()? {
            (0, n) if n <= i64::MAX as u64 => Ok(n as i64),
            (1, n) if n < i64::MAX as u64 => Ok(-1 - n as i64),
            _ => Err("COSE key: expected an integer".into()),
        }
    }
    fn bytes(&mut self) -> Result<Vec<u8>, String> {
        match self.head()? {
            (2, n) if n <= 1024 => {
                let n = n as usize;
                let v = self.b.get(self.i..self.i + n).ok_or("COSE key is truncated")?.to_vec();
                self.i += n;
                Ok(v)
            }
            _ => Err("COSE key: expected a byte string".into()),
        }
    }
    fn skip(&mut self) -> Result<(), String> {
        match self.head()? {
            (0, _) | (1, _) => Ok(()),
            (2, n) | (3, n) if n <= 1024 => {
                let n = n as usize;
                self.b.get(self.i..self.i + n).ok_or("COSE key is truncated")?;
                self.i += n;
                Ok(())
            }
            _ => Err("COSE key holds an unexpected value".into()),
        }
    }
}

// ---------------------------------------------------------------------------
//  Enrolment of a credential (§15.5)
// ---------------------------------------------------------------------------

/// The text a new credential signs when it is pinned.
pub fn enrol_text(handle: &str, new_pd: &str) -> String {
    format!("{ENROL_DOMAIN}\n{handle}\n{new_pd}")
}

/// Every credential `new` names that `old` does not must come with an
/// enrolment: an assertion by it over the enrolment text, and, when it names
/// `enrolled_by`, a fresh token from that provider for that subject.
pub(crate) fn check_enrolments(
    old: Option<&KeyPolicy>,
    new: &KeyPolicy,
    handle: &str,
    new_pd: &str,
    enrolments: &[Enrolment],
    now: u64,
) -> Result<(), String> {
    let known = |c: &CredentialPrincipal| {
        old.is_some_and(|old| {
            old.principals
                .managers
                .iter()
                .chain(&old.principals.auditors)
                .any(|p| matches!(p, Principal::Credential(o) if o.credential_id == c.credential_id))
        })
    };
    let slots = new
        .principals
        .managers
        .iter()
        .enumerate()
        .map(|(i, p)| (PrincipalRef::Manager(i as u32), p))
        .chain(new.principals.auditors.iter().enumerate().map(|(i, p)| (PrincipalRef::Auditor(i as u32), p)));
    let text = enrol_text(handle, new_pd);
    for (r, p) in slots {
        let Principal::Credential(c) = p else { continue };
        if known(c) {
            continue;
        }
        let e = enrolments
            .iter()
            .find(|e| e.approver == r)
            .ok_or_else(|| format!("{r:?}: a new credential comes with its enrolment (an assertion over the enrolment text)"))?;
        verify_assertion(c, &e.assertion, &text).map_err(|x| format!("{r:?} enrolment: {x}"))?;
        if let Some(by) = &c.enrolled_by {
            let p = new
                .providers
                .get(by.provider as usize)
                .ok_or_else(|| format!("{r:?}: enrolled_by names no provider of the key"))?;
            let token = e
                .vouch_token
                .as_deref()
                .ok_or_else(|| format!("{r:?}: enrolled_by needs a token from that provider"))?;
            let v = crate::providers::verify(token, p).map_err(|x| format!("{r:?} vouching token: {x}"))?;
            if v.sub != by.sub {
                return Err(format!("{r:?}: the vouching token is for another subject"));
            }
            if v.iat == 0 || now.saturating_sub(v.iat) > VOUCH_FRESH_SECS {
                return Err(format!("{r:?}: the vouching token is older than {VOUCH_FRESH_SECS} s"));
            }
        }
    }
    Ok(())
}
