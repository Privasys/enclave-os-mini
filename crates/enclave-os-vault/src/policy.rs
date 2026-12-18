// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Vault policy evaluation.
//!
//! Two entry points:
//!
//! 1. [`resolve_caller`] determines which slot in the key's [`PrincipalSet`]
//!    the caller occupies, given the [`RequestContext`]. It returns
//!    `None` if the caller is not in the set at all.
//!
//! 2. [`evaluate_op`] checks that there is an [`OperationRule`] in the
//!    policy that grants the requested [`Operation`] to the caller's
//!    resolved principal.
//!
//! And one bonus, used by `UpdatePolicy`:
//!
//! 3. [`evaluate_policy_update`] computes which top-level [`PolicyField`]s
//!    differ between the old and new policy and checks each against
//!    [`Mutability`](crate::types::Mutability) for the caller's role.

use std::string::String;
use std::vec::Vec;

use enclave_os_common::digest;
use enclave_os_common::hex::hex_encode;
use enclave_os_common::modules::RequestContext;
use enclave_os_common::oidc::OidcClaims;

use crate::quote::{dissect_peer_cert, parse_quote, TeeType};
use crate::types::{
    AttestationProfile, Condition, KeyPolicy, Measurement, Operation,
    OperationRule, PolicyField, Principal, PrincipalRef,
};

/// Per-operation binding data for `Condition::OidcStepUp` (binding v2, wire
/// formats §5), supplied by the handler that knows the operation and its target.
pub struct OpBinding {
    /// The key's `policy_version` at the time of the operation.
    pub policy_version: u32,
    /// What a binding v2 needs. `None` where the operation has no binding form.
    pub v2: Option<OpBindingV2>,
}

/// The operation's part of a binding v2: its name and target, computed by
/// the vault, and the members the request names.
pub struct OpBindingV2 {
    /// `promote`, `export`, `update_policy`, `delete`, ...
    pub op: &'static str,
    /// The target as wire formats §5 defines it per op, or why it could not be
    /// computed (for example a new policy that is not canonical).
    pub target: Result<String, String>,
    /// The request's sorted member ids, if it sent any.
    pub members: Option<Vec<String>>,
    /// The proofs the request carries for `Approvals` conditions (wire
    /// formats §13.3).
    pub approvals: Vec<crate::types::ApprovalEntry>,
}

impl OpBindingV2 {
    /// The binding of `op` on `target`, with the members and approvals the
    /// request sent.
    pub fn from_request(
        op: &'static str,
        target: Result<String, String>,
        binding: Option<crate::types::BindingV2Request>,
    ) -> OpBindingV2 {
        let (members, approvals) = match binding {
            Some(b) => (Some(b.members), b.approvals),
            None => (None, Vec::new()),
        };
        OpBindingV2 { op, target, members, approvals }
    }
}

/// Write-time checks of a profile:
/// - hardware pinning (wire formats §14): at most 64 entries, each 2 to 128
///   lower-case hex digits of whole bytes, no duplicates. Malformed values are
///   refused here, never normalised.
/// - no attestation-server SPKI pin (security sweep 2026-12-01): the vault does
///   not check `pinned_spki_sha256_hex` when it connects, so a policy may not
///   set it and claim a protection it does not get. The field stays, always
///   `null`, so stored policies and their digests are unchanged.
pub fn check_platform_ids(profile: &AttestationProfile) -> Result<(), String> {
    if profile.attestation_servers.iter().any(|s| s.pinned_spki_sha256_hex.is_some()) {
        return Err(
            "attestation_servers: pinned_spki_sha256_hex is not supported (the vault does not check it); leave it null"
                .into(),
        );
    }
    let ids = &profile.allowed_platform_ids;
    if ids.len() > 64 {
        return Err("allowed_platform_ids: at most 64 platforms".into());
    }
    for (i, id) in ids.iter().enumerate() {
        let ok = (2..=128).contains(&id.len())
            && id.len() % 2 == 0
            && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !ok {
            return Err(format!(
                "allowed_platform_ids[{i}] {id:?} is not 2 to 128 lower-case hex digits"
            ));
        }
        if ids[..i].contains(id) {
            return Err(format!("allowed_platform_ids[{i}] {id:?} is listed twice"));
        }
    }
    Ok(())
}

/// [`check_platform_ids`] on every TEE profile of `policy`.
pub fn check_policy_platform_ids(policy: &KeyPolicy) -> Result<(), String> {
    for p in &policy.principals.tees {
        if let Principal::Tee(profile) = p {
            check_platform_ids(profile)?;
        }
    }
    Ok(())
}

/// Canonical digest of an [`AttestationProfile`] for operation binding: the
/// SHA-256 (hex) of its measurements + required OIDs, each rendered as a stable
/// `kind:value` line, lowercased, sorted, and newline-joined. MUST be computed
/// identically by the IdP and client. See the vault promote-step-up design.
pub fn profile_binding_digest(profile: &AttestationProfile) -> String {
    let mut parts: Vec<String> = Vec::new();
    for m in &profile.measurements {
        match m {
            Measurement::Mrenclave(v) => parts.push(format!("mrenclave:{}", v.to_lowercase())),
            Measurement::Tdx { mrtd, rtmr1, rtmr2 } => {
                parts.push(format!("mrtd:{}", mrtd.to_lowercase()));
                parts.push(format!("rtmr1:{}", rtmr1.to_lowercase()));
                parts.push(format!("rtmr2:{}", rtmr2.to_lowercase()));
            }
        }
    }
    for o in &profile.required_oids {
        parts.push(format!("oid:{}={}", o.oid, o.value.to_lowercase()));
    }
    // Hardware pinning (wire formats §14): absent, the digest is unchanged.
    for p in &profile.allowed_platform_ids {
        parts.push(format!("platform:{}", p.to_lowercase()));
    }
    parts.sort();
    let joined = parts.join("\n");
    hex_encode(digest::digest(&digest::SHA256, joined.as_bytes()).as_ref())
}

// ---------------------------------------------------------------------------
//  Caller role (for mutability checks)
// ---------------------------------------------------------------------------

/// Which slot in the [`PrincipalSet`] the caller resolved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerRole {
    Owner,
    Manager,
    Auditor,
    Tee,
}

// ---------------------------------------------------------------------------
//  Caller resolution
// ---------------------------------------------------------------------------

/// Determine which principal in the policy the caller authenticated as.
///
/// Tries OIDC first (Owner > Managers > Auditors), then mutual RA-TLS
/// against any `Principal::Tee` in `principals.tees`. Returns the
/// matching [`PrincipalRef`] and its [`CallerRole`].
pub fn resolve_caller(
    policy: &KeyPolicy,
    ctx: &RequestContext,
) -> Option<(PrincipalRef, CallerRole)> {
    // The bearer verified for each of the key's own providers it claims
    // (wire formats §15.3); empty for a key without providers.
    let at_providers = crate::providers::callers(policy, ctx.bearer.as_deref());
    let person = |p: &Principal| -> bool {
        match p {
            Principal::Oidc { provider: Some(i), sub, required_roles, .. } => at_providers
                .get(i)
                .is_some_and(|c| subject_matches(sub, required_roles, &c.sub, |r| c.has_roles(r))),
            _ => ctx.oidc_claims.as_ref().is_some_and(|c| oidc_matches(p, c)),
        }
    };
    if person(&policy.principals.owner) {
        return Some((PrincipalRef::Owner, CallerRole::Owner));
    }
    for (i, p) in policy.principals.managers.iter().enumerate() {
        if person(p) {
            return Some((PrincipalRef::Manager(i as u32), CallerRole::Manager));
        }
    }
    for (i, p) in policy.principals.auditors.iter().enumerate() {
        if person(p) {
            return Some((PrincipalRef::Auditor(i as u32), CallerRole::Auditor));
        }
    }

    if let Some(peer_der) = ctx.peer_cert_der.as_deref() {
        for (i, p) in policy.principals.tees.iter().enumerate() {
            if let Principal::Tee(profile) = p {
                if tee_matches(profile, peer_der, ctx.peer_evidence.as_ref()) {
                    return Some((PrincipalRef::Tee(i as u32), CallerRole::Tee));
                }
            }
        }
    }
    None
}

/// `Principal::Oidc` match.
///
/// Two modes:
///   - **subject-bound** (`sub` set): the caller's `sub` must match exactly AND
///     every `required_roles` entry must be present.
///   - **role-only** (`sub` empty): matches ANY subject that holds all
///     `required_roles`. This lets a policy name a *set* of callers by role
///     (e.g. an app's team via `privasys-platform:app:<id>:approver`) so the
///     policy never has to change as the membership changes.
///
/// Safety guard: an empty `sub` with empty `required_roles` would match every
/// caller, which is never the intent — it is refused.
pub(crate) fn oidc_matches(principal: &Principal, claims: &OidcClaims) -> bool {
    match principal {
        // A principal at the vault's default provider, the legacy form.
        Principal::Oidc {
            provider: None,
            sub,
            required_roles,
            ..
        } => subject_matches(sub, required_roles, &claims.sub, |r| has_required_roles(claims, r)),
        // A principal at one of the key's own providers never matches the
        // default provider's claims, whatever its subject string.
        Principal::Oidc { provider: Some(_), .. } => false,
        Principal::Tee(_) | Principal::Holder { .. } | Principal::Credential(_) => false,
    }
}

/// The subject-bound or role-only match, for any provider.
pub(crate) fn subject_matches(
    sub: &str,
    required_roles: &[String],
    caller_sub: &str,
    has_roles: impl Fn(&[String]) -> bool,
) -> bool {
    if sub.is_empty() {
        return !required_roles.is_empty() && has_roles(required_roles);
    }
    sub == caller_sub && has_roles(required_roles)
}

/// True iff every name in `required_roles` is present in the verified
/// claims (case-insensitive string match against the raw role strings
/// from the JWT).
pub fn has_required_roles(claims: &OidcClaims, required_roles: &[String]) -> bool {
    if required_roles.is_empty() {
        return true;
    }
    required_roles
        .iter()
        .all(|r| claims.roles.iter().any(|c| c.eq_ignore_ascii_case(r)))
}

/// Verify that the peer cert satisfies a given `AttestationProfile`.
///
/// Performs (in order):
///   1. cert dissection (quote + OID claims + pubkey),
///   2. attestation server verification of the quote (incl. the Intel TCB
///      status gate against `profile.acceptable_tcb_statuses`),
///   3. parse + measurement match against `profile.measurements`,
///   4. the peer's evidence, presented after the handshake and bound by the
///      ingress server to the peer's leaf key and this connection (RA-TLS v2),
///   5. required OID extension match.
pub(crate) fn tee_matches(
    profile: &AttestationProfile,
    peer_der: &[u8],
    peer_evidence: Option<&enclave_os_common::modules::PeerEvidence>,
) -> bool {
    // A TEE principal must have presented evidence for its leaf on this
    // connection; a v2 leaf carries none itself.
    let Some(pe) = peer_evidence else { return false };
    let evidence = match dissect_peer_cert(peer_der, &pe.quote) {
        Ok(e) => e,
        Err(_) => return false,
    };

    // 2. Attestation server verification: this enclave's own servers, always,
    // plus the profile's; every one must confirm.
    let Some(urls) = crate::tee_servers::tee_servers(
        profile,
        enclave_os_common::attestation_servers::server_urls(),
    ) else {
        return false;
    };
    // The servers' verdict on this exact evidence, in this verification
    // context, may come from the short-lived cache (verdict_cache.rs); every
    // check below runs on each call against the current profile.
    let key_digest = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        &crate::verdict_cache::key_material(&evidence.evidence, &urls, &profile.allowed_platform_ids),
    );
    let mut key = [0u8; 32];
    key.copy_from_slice(key_digest.as_ref());
    let valid_until = enclave_os_common::attest::quote_valid_until(&pe.quote_time)
        .and_then(|t| u64::try_from(t).ok());

    crate::verdict_cache::verdicts_then_checks(
        &VERDICTS,
        key,
        crate::now_secs(),
        valid_until,
        urls.len(),
        || {
            enclave_os_egress::attestation::verify_quote_for_platforms(
                &evidence.evidence,
                &urls,
                &profile.allowed_platform_ids,
            )
        },
        |(hits, misses)| {
            enclave_os_common::enclave_log_info!("verdict cache: hits={hits} misses={misses}");
        },
        |verdicts| admit(verdicts, profile, &evidence),
    )
}

/// Verdicts of the attestation servers, cached for a few minutes per
/// evidence and verification context.
static VERDICTS: std::sync::Mutex<
    crate::verdict_cache::VerdictCache<enclave_os_egress::attestation::VerifyResponse>,
> = std::sync::Mutex::new(crate::verdict_cache::VerdictCache::new());

/// Everything checked on each call, whether the verdicts came from the
/// servers just now or from the cache: the platform list, the TCB status,
/// the measurement and the required OIDs, against the current profile.
fn admit(
    verdicts: &[enclave_os_egress::attestation::VerifyResponse],
    profile: &AttestationProfile,
    evidence: &crate::quote::PeerEvidence,
) -> bool {
    // Hardware pinning (wire formats §14): every server must report a
    // platform identity on the list. No report, no release.
    if enclave_os_egress::attestation::platform_allowed(verdicts, &profile.allowed_platform_ids).is_err() {
        return false;
    }
    // Enforce the Intel platform TCB status reported by each server against
    // the profile's acceptable set (opt-in: `None` = legacy policy, no check;
    // `Some` = secure floor + explicit relaxations; `Revoked` always fails,
    // opt-in or not). A server that reports no status is accepted for
    // compatibility — the sgx.fail downgrade gate only tightens when the
    // hardened attestation server actually derives a status.
    for v in verdicts {
        if !enclave_os_egress::attestation::tcb_status_acceptable(
            &v.tcb_status,
            profile.acceptable_tcb_statuses.as_deref(),
        ) {
            return false;
        }
    }

    // 3. Parse + measurement match.
    let identity = match parse_quote(&evidence.evidence) {
        Ok(q) => q,
        Err(_) => return false,
    };
    if !measurement_matches(&identity, &profile.measurements) {
        return false;
    }

    // 4. Binding: verified by the ingress server when the peer presented its
    // evidence (report_data over the leaf key, the client context and the
    // connection's exporter value); the evidence reaches this policy only
    // after that check.

    // 5. Required OIDs.
    required_oids_met(&evidence.oid_claims, &profile.required_oids)
}

/// Whether every required OID is among the claims with exactly the required
/// value (lower-case hex of the raw extension value).
pub(crate) fn required_oids_met(claims: &[(String, String)], required: &[crate::types::OidRequirement]) -> bool {
    required
        .iter()
        .all(|req| claims.iter().any(|(oid, val)| oid == &req.oid && val == &req.value))
}

fn measurement_matches(identity: &crate::quote::QuoteIdentity, allowed: &[Measurement]) -> bool {
    let m = identity.measurement.to_lowercase();
    // OR across the allowed list (supports old+new build during a promote
    // window); AND within a TDX entry — MRTD *and* both image-derived RTMRs must
    // match, since MRTD alone (the TD firmware) does not identify the guest build.
    allowed.iter().any(|am| match (am, identity.tee) {
        (Measurement::Mrenclave(s), TeeType::Sgx) => s.to_lowercase() == m,
        (Measurement::Tdx { mrtd, rtmr1, rtmr2 }, TeeType::Tdx) => {
            let r1 = match identity.rtmr1.as_deref() {
                Some(v) => v.to_lowercase(),
                None => return false,
            };
            let r2 = match identity.rtmr2.as_deref() {
                Some(v) => v.to_lowercase(),
                None => return false,
            };
            mrtd.to_lowercase() == m
                && rtmr1.to_lowercase() == r1
                && rtmr2.to_lowercase() == r2
        }
        _ => false,
    })
}

// ---------------------------------------------------------------------------
//  Op evaluation
// ---------------------------------------------------------------------------

/// Verify the caller is allowed to perform `op` on the key whose policy
/// is `policy`.
pub fn evaluate_op(
    policy: &KeyPolicy,
    op: Operation,
    handle: &str,
    ctx: &RequestContext,
    op_binding: Option<&OpBinding>,
) -> Result<(), String> {
    evaluate_op_step_up(policy, op, handle, ctx, op_binding).map(|_| ())
}

/// [`evaluate_op`], also telling whether the rule that granted `op` holds a
/// WebAuthn `OidcStepUp`, which `evaluate_conditions` always checks as a
/// single-use binding v2 on `op_binding`'s operation and target.
pub(crate) fn evaluate_op_step_up(
    policy: &KeyPolicy,
    op: Operation,
    handle: &str,
    ctx: &RequestContext,
    op_binding: Option<&OpBinding>,
) -> Result<bool, String> {
    let (caller_ref, _role) = resolve_caller(policy, ctx).ok_or_else(|| {
        "caller is not in policy.principals (no OIDC subject or RA-TLS TEE \
         matches the key's PrincipalSet)"
            .to_string()
    })?;

    // First filter rules that grant op to caller. Then require at least
    // one of those rules to have all of its `requires` conditions met.
    let mut last_err: Option<String> = None;
    for rule in policy.operations.iter() {
        if !rule.ops.contains(&op) || !rule_grants_to(rule, caller_ref) {
            continue;
        }
        match evaluate_conditions(
            policy,
            &rule.requires,
            handle,
            ctx,
            op_binding,
        ) {
            Ok(()) => {
                return Ok(rule.requires.iter().any(|c| {
                    matches!(c, Condition::OidcStepUp { required_amr, .. } if required_amr.iter().any(|a| a == "webauthn"))
                }))
            }
            Err(e) => last_err = Some(e),
        }
    }

    Err(match last_err {
        Some(e) => format!(
            "no OperationRule grants {:?} to caller with all conditions met: {}",
            op, e
        ),
        None => format!(
            "caller is in policy.principals but no OperationRule grants {:?}",
            op
        ),
    })
}

fn rule_grants_to(rule: &OperationRule, caller: PrincipalRef) -> bool {
    rule.principals.iter().any(|p| match (*p, caller) {
        (PrincipalRef::Owner, PrincipalRef::Owner) => true,
        (PrincipalRef::Manager(a), PrincipalRef::Manager(b)) => a == b,
        (PrincipalRef::Auditor(a), PrincipalRef::Auditor(b)) => a == b,
        (PrincipalRef::Tee(a), PrincipalRef::Tee(b)) => a == b,
        (PrincipalRef::AnyTee, PrincipalRef::Tee(_)) => true,
        _ => false,
    })
}

// ---------------------------------------------------------------------------
//  Condition evaluation
// ---------------------------------------------------------------------------

fn evaluate_conditions(
    policy: &KeyPolicy,
    conditions: &[Condition],
    handle: &str,
    ctx: &RequestContext,
    op_binding: Option<&OpBinding>,
) -> Result<(), String> {
    // Trusted time, read only by the conditions that need it. Without it
    // they cannot be checked and deny.
    let now = || {
        enclave_os_common::ocall::get_current_time()
            .map_err(|_| "no trusted time to evaluate a time-bound condition".to_string())
    };
    // A rule's approval is checked once: a second step-up on the same rule
    // would otherwise spend the same single-use approval twice.
    let mut bound = false;
    for cond in conditions {
        match cond {
            Condition::OidcStepUp {
                required_amr,
                fresh_for_seconds,
                binding: binding_version,
                ..
            } => {
                let claims = ctx
                    .oidc_claims
                    .as_ref()
                    .ok_or_else(|| "OidcStepUp: no OIDC bearer in request".to_string())?;
                if !claims.has_amr(required_amr) {
                    return Err(format!(
                        "OidcStepUp: token amr {:?} does not satisfy required {:?}",
                        claims.amr, required_amr
                    ));
                }
                if *fresh_for_seconds > 0 {
                    if claims.iat == 0 {
                        return Err(
                            "OidcStepUp: token has no iat; cannot prove freshness".to_string()
                        );
                    }
                    let now = now()?;
                    if now.saturating_sub(claims.iat) > *fresh_for_seconds {
                        return Err(format!(
                            "OidcStepUp: token age {}s exceeds fresh_for_seconds={}",
                            now.saturating_sub(claims.iat),
                            fresh_for_seconds
                        ));
                    }
                }
                // Every step-up is bound to its operation by binding v2 (wire
                // formats §5). Keys written before v2 carry `binding: 0` and
                // `operation_bound`; both are kept as stored and read as v2.
                if *binding_version != 0 && *binding_version != 2 {
                    return Err(format!("OidcStepUp: unknown binding version {binding_version}"));
                }
                if !bound {
                    if op_binding.and_then(|b| b.v2.as_ref()).is_none() {
                        return Err("OidcStepUp: binding v2 required but this operation carries no binding".into());
                    }
                    check_binding_v2(claims, handle, op_binding, now()?)?;
                    bound = true;
                }
            }
            Condition::Approvals {
                from,
                min_distinct,
                distinct_from_proposer,
            } => {
                crate::approvals::check_approvals(
                    policy,
                    from,
                    *min_distinct,
                    *distinct_from_proposer,
                    handle,
                    op_binding,
                    ctx,
                    now()?,
                )?;
            }
        }
    }
    Ok(())
}

/// The owner, with a fresh WebAuthn step-up bound to this operation: what
/// resharing a threshold key requires, as exporting a secret does. Whatever
/// the key's policy says, only its owner moves it, and only with a wallet
/// approval naming exactly where it goes: binding v2 op `reshare`, target the
/// hex resharing context (wire formats §5).
pub(crate) fn require_owner_step_up(
    policy: &KeyPolicy,
    policy_version: u32,
    handle: &str,
    context_hex: &str,
    members: Option<Vec<String>>,
    ctx: &RequestContext,
) -> Result<(), String> {
    match resolve_caller(policy, ctx) {
        Some((_, CallerRole::Owner)) => {}
        _ => return Err("only the key's owner may reshare it".into()),
    }
    let step_up = [Condition::OidcStepUp {
        required_amr: vec!["webauthn".into()],
        operation_bound: true,
        fresh_for_seconds: RESHARE_STEP_UP_FRESH_SECONDS,
        binding: 2,
    }];
    let binding = OpBinding {
        policy_version,
        v2: Some(OpBindingV2 {
            op: "reshare",
            target: Ok(context_hex.to_string()),
            members,
            approvals: Vec::new(),
        }),
    };
    evaluate_conditions(
        policy,
        &step_up,
        handle,
        ctx,
        Some(&binding),
    )
}


/// Check a token's `vault_op` against binding v2 (wire formats §5): the request
/// names this vault among its members, and the text rebuilt from the
/// operation, the key's state and the token's own fields hashes to it.
fn check_binding_v2(
    claims: &enclave_os_common::oidc::OidcClaims,
    handle: &str,
    op_binding: Option<&OpBinding>,
    now: u64,
) -> Result<(), String> {
    let binding = op_binding.ok_or_else(|| {
        "OidcStepUp: binding v2 required but this operation carries no binding".to_string()
    })?;
    let v2 = binding.v2.as_ref().ok_or_else(|| {
        "OidcStepUp: binding v2 required but this operation has no v2 form".to_string()
    })?;
    let members = v2.members.as_ref().ok_or_else(|| {
        "OidcStepUp: binding v2 required: the request must name its members".to_string()
    })?;
    let target = v2.target.as_ref().map_err(|e| format!("OidcStepUp: {e}"))?;
    let (_, own, _) = crate::v2::own_identity()?;
    crate::v2::check_members(members, &own)?;

    let vault_op = claims
        .vault_op
        .as_deref()
        .ok_or_else(|| "OidcStepUp: token has no vault_op binding claim".to_string())?;
    let nonce = claims
        .nonce
        .as_deref()
        .ok_or_else(|| "OidcStepUp: token has no nonce claim".to_string())?;
    if now > claims.exp || claims.exp > now.saturating_add(crate::v2::max_lifetime(v2.op)) {
        return Err("OidcStepUp: binding v2 expiry out of range".into());
    }
    let approver = format!("oidc:0:{}", claims.sub);
    for (name, value) in [
        ("handle", handle),
        ("target", target.as_str()),
        ("approver", approver.as_str()),
        ("nonce", nonce),
    ] {
        crate::v2::check_line(name, value)?;
    }
    let text = crate::v2::binding_v2_text(
        members,
        v2.op,
        handle,
        target,
        binding.policy_version,
        &approver,
        "-",
        nonce,
        claims.exp,
    );
    if crate::v2::vault_op_v2(&text) != vault_op {
        return Err("OidcStepUp: vault_op does not bind this operation (binding v2)".into());
    }
    if !crate::v2::spend_binding(&text, claims.exp, now) {
        return Err("OidcStepUp: this approval was already used".into());
    }
    Ok(())
}

/// The owner's bound `create` approval of a new key (wire formats §9.3.1): the
/// bearer is the policy owner, with a fresh passkey step-up whose binding v2
/// names `create`, the handle, and `PD` of the policy as the vault will store
/// it, at policy version 0.
pub(crate) fn require_owner_create(
    policy: &KeyPolicy,
    handle: &str,
    members: Option<Vec<String>>,
    ctx: &RequestContext,
) -> Result<(), String> {
    let owner = crate::owner_oidc_sub(&policy.principals.owner)
        .ok_or_else(|| "the key's owner is not an OIDC subject".to_string())?;
    let claims = ctx.oidc_claims.as_ref().ok_or_else(|| {
        "this handle needs its owner's create approval: the bearer must be the owner's step-up"
            .to_string()
    })?;
    if claims.sub != owner {
        return Err("only the key's owner may approve its creation".into());
    }
    let pd = crate::v2::stored_policy_digest(policy)?;
    let binding = OpBinding {
        policy_version: 0,
        v2: Some(OpBindingV2 {
            op: "create",
            target: Ok(pd),
            members,
            approvals: Vec::new(),
        }),
    };
    evaluate_conditions(
        policy,
        &[crate::v2::canonical_step_up()],
        handle,
        ctx,
        Some(&binding),
    )
    .map_err(|e| format!("the owner's create approval: {e}"))
}

/// How fresh the owner's step-up must be to reshare (as for export).
pub(crate) const RESHARE_STEP_UP_FRESH_SECONDS: u64 = 300;

// ---------------------------------------------------------------------------
//  Policy update evaluation
// ---------------------------------------------------------------------------

/// Validate a policy replacement against `Mutability`.
///
/// Computes the set of top-level [`PolicyField`]s that differ between
/// `old` and `new`. Rejects if any differ that are immutable, or that
/// the caller's role is not allowed to change.
pub fn evaluate_policy_update(
    old: &KeyPolicy,
    new: &KeyPolicy,
    role: CallerRole,
) -> Result<(), String> {
    let mut changed = crate::mutability::diff_policy_fields(old, new);
    if changed.is_empty() {
        return Ok(());
    }
    let m = &old.mutability;
    // Formats §13.8: the owner may add pinned wallet holders, even where
    // `owner_can` lists neither the managers nor the operation rules, when
    // the change only adds holders and Approvals from them. A frozen
    // (`immutable`) field stays frozen.
    if role == CallerRole::Owner
        && changed.iter().all(|f| matches!(f, PolicyField::Managers | PolicyField::Operations))
        && !m.immutable.contains(&PolicyField::Managers)
        && !m.immutable.contains(&PolicyField::Operations)
        && (crate::v2::approver_addition(old, new).is_ok()
            || crate::v2::approver_removal(old, new).is_ok())
    {
        changed.clear();
    }
    // Formats §4.1: the owner may change the operation rules, even where
    // `owner_can` does not list them, when the change is exactly a strict
    // tightening (the canonical bound step-up added to all-person rules).
    // A frozen (`immutable`) field stays frozen.
    if role == CallerRole::Owner
        && changed.contains(&PolicyField::Operations)
        && !m.immutable.contains(&PolicyField::Operations)
        && crate::v2::tightening_rules(old, new).is_ok_and(|t| !t.is_empty())
    {
        changed.retain(|f| *f != PolicyField::Operations);
        if changed.is_empty() {
            return Ok(());
        }
    }
    let owner = match role {
        CallerRole::Owner => true,
        CallerRole::Manager => false,
        CallerRole::Auditor | CallerRole::Tee => {
            return Err(format!(
                "caller role {:?} is not allowed to change any policy field",
                role
            ));
        }
    };
    crate::mutability::person_may_change(m, owner, &format!("{:?}", role), &changed)?;
    // Append/strengthen-only: an UpdatePolicy may not drop an OID the key already
    // enforces on every accepted measurement (e.g. downgrade an MR_APP key to
    // MR_ENCLAVE by removing the app-id at 3.6). Independent of Mutability, so it
    // holds however many approvals the caller carries. See the MR_APP sealing design.
    let old_required = key_required_oids(old);
    let new_required = key_required_oids(new);
    for oid in &old_required {
        if !new_required.iter().any(|o| o == oid) {
            return Err(format!(
                "required OID {} cannot be dropped: required_oids are append/strengthen-only",
                oid
            ));
        }
    }
    // The auto-migrate opt-in is a standing trust grant to the platform's own
    // enclave-upgrade approval; only the key OWNER may flip it, in either
    // direction. Unconditional like the OID rule above — the flag rides inside
    // `Lifecycle`, whose Mutability entry a policy may hand to managers for
    // TTL tuning, and that delegation must never extend to this grant.
    if old.lifecycle.auto_migrate_to_next_attestation_profile
        != new.lifecycle.auto_migrate_to_next_attestation_profile
        && role != CallerRole::Owner
    {
        return Err(
            "lifecycle.auto_migrate_to_next_attestation_profile may only be changed by the key owner"
                .into(),
        );
    }
    Ok(())
}

/// True iff `staged` differs from the accepted profile `active` ONLY in the
/// platform-runtime measurement — the acceptance test for the auto-migrate
/// opt-in ([`crate::types::Lifecycle`]). Requires:
///   - identical `required_oids` (as an unordered set; both sides are
///     normalised, so the app-code digest at …65230.3.2 and the app id at
///     …3.6 must be byte-identical),
///   - identical `attestation_servers` (URL + pinned SPKI, unordered),
///   - identical `acceptable_tcb_statuses` (unordered — a migration must not
///     change the TCB acceptance policy),
///   - non-empty measurement lists of the SAME TEE family on both sides
///     (all-SGX or all-TDX — a runtime roll never changes the TEE type),
///   - actually different measurements (an identical profile is a re-stage,
///     not a migration — the caller dedupes that separately).
/// `name` is advisory display text and deliberately ignored.
pub(crate) fn runtime_only_delta(staged: &AttestationProfile, active: &AttestationProfile) -> bool {
    if !same_elements(&staged.required_oids, &active.required_oids) {
        return false;
    }
    if !same_elements(&staged.attestation_servers, &active.attestation_servers) {
        return false;
    }
    // A migration must not smuggle a TCB-policy change past the owner: the
    // acceptable-TCB set has to be the same policy on both sides (None==None,
    // or Some sets equal as unordered element sets).
    if !same_tcb(staged, active) {
        return false;
    }
    let family = |ms: &[Measurement]| -> Option<bool> {
        // Some(true) = all SGX, Some(false) = all TDX, None = empty or mixed.
        let mut it = ms.iter().map(|m| matches!(m, Measurement::Mrenclave(_)));
        let first = it.next()?;
        if it.all(|f| f == first) {
            Some(first)
        } else {
            None
        }
    };
    match (family(&staged.measurements), family(&active.measurements)) {
        (Some(a), Some(b)) if a == b => {}
        _ => return false,
    }
    // A runtime roll never moves a key to other hardware (wire formats §14):
    // that is the owner's decision.
    if !same_elements(&staged.allowed_platform_ids, &active.allowed_platform_ids) {
        return false;
    }
    staged.measurements != active.measurements
}

/// The same TCB acceptance policy on both profiles: none on either, or the
/// same set of statuses.
fn same_tcb(a: &AttestationProfile, b: &AttestationProfile) -> bool {
    match (&a.acceptable_tcb_statuses, &b.acceptable_tcb_statuses) {
        (None, None) => true,
        (Some(x), Some(y)) => same_elements(x, y),
        _ => false,
    }
}

/// A staged build must keep who vouches for the key's enclaves: the
/// attestation servers and the TCB acceptance policy of one of the key's
/// accepted builds. The promote binding covers measurements, OIDs and
/// platforms only, so an approver could not see a change of server; changing
/// them is a rules change (`UpdatePolicy`, which binds the whole policy). A
/// key with no accepted build yet has nothing to keep, so its first build is
/// a rules change too: staging onto it is refused.
pub(crate) fn keeps_key_trust(staged: &AttestationProfile, policy: &KeyPolicy) -> Result<(), String> {
    let mut accepted = policy
        .principals
        .tees
        .iter()
        .filter_map(|p| match p {
            Principal::Tee(t) => Some(t),
            _ => None,
        })
        .peekable();
    if accepted.peek().is_none() {
        return Err("the key has no accepted build yet: add its first build with a rules change (UpdatePolicy), which binds its attestation servers and TCB rules".into());
    }
    if accepted.any(|t| {
        same_elements(&staged.attestation_servers, &t.attestation_servers) && same_tcb(staged, t)
    }) {
        return Ok(());
    }
    Err("the staged build names other attestation servers or TCB rules than the key's accepted builds: change those with a rules change (UpdatePolicy), not a promote".into())
}

/// Unordered, duplicate-insensitive equality for small profile field vecs.
fn same_elements<T: PartialEq>(a: &[T], b: &[T]) -> bool {
    a.iter().all(|x| b.contains(x)) && b.iter().all(|x| a.contains(x))
}

/// The one required OID an owner may drop from a key by promoting a profile
/// without it: the workload's network egress rules (…65230.5.3). The owner
/// decides what their app may reach; every other required OID stays
/// append/strengthen-only.
pub(crate) const OWNER_DROPPABLE_OIDS: &[&str] =
    &[enclave_os_common::oids::APP_NETWORK_EGRESS_OID_STR];

/// The OIDs the key enforces on every accepted profile that `promoted` lacks:
/// `(droppable, refused)`. `refused` keeps the key's order, so the first one
/// is the OID the strengthen-only error names, as before.
pub(crate) fn missing_required_oids(
    policy: &KeyPolicy,
    promoted: &AttestationProfile,
) -> (Vec<String>, Vec<String>) {
    key_required_oids(policy)
        .into_iter()
        .filter(|oid| !promoted.required_oids.iter().any(|r| &r.oid == oid))
        .partition(|oid| OWNER_DROPPABLE_OIDS.contains(&oid.as_str()))
}

/// The OIDs that EVERY accepted Tee profile already requires (the intersection of
/// each profile's required-OID set). Such an OID is structurally enforced by the
/// key: removing it from any one profile would let a matching caller bypass it.
/// Used to keep `required_oids` append/strengthen-only across UpdatePolicy and
/// PromotePendingProfile.
pub(crate) fn key_required_oids(policy: &KeyPolicy) -> Vec<String> {
    let mut profiles = policy.principals.tees.iter().filter_map(|p| match p {
        Principal::Tee(profile) => Some(&profile.required_oids),
        _ => None,
    });
    let first = match profiles.next() {
        Some(f) => f,
        None => return Vec::new(),
    };
    let mut acc: Vec<String> = first.iter().map(|r| r.oid.clone()).collect();
    for reqs in profiles {
        acc.retain(|oid| reqs.iter().any(|r| &r.oid == oid));
    }
    acc
}

#[cfg(test)]
mod oidc_match_tests {
    use super::*;
    use enclave_os_common::oidc::OidcClaims;

    fn claims(sub: &str, roles: &[&str]) -> OidcClaims {
        OidcClaims {
            sub: sub.into(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
            is_manager: false,
            is_monitoring: false,
            amr: Vec::new(),
            acr: None,
            iat: 0,
            exp: 0,
            vault_op: None,
            nonce: None,
        }
    }

    fn oidc(sub: &str, roles: &[&str]) -> Principal {
        Principal::Oidc {
            issuer: "https://privasys.id".into(),
            sub: sub.into(),
            required_roles: roles.iter().map(|s| s.to_string()).collect(),
            provider: None,
        }
    }

    #[test]
    fn subject_bound_requires_exact_sub() {
        let p = oidc("user-1", &[]);
        assert!(oidc_matches(&p, &claims("user-1", &[])));
        assert!(!oidc_matches(&p, &claims("user-2", &[])));
    }

    #[test]
    fn subject_bound_also_requires_roles() {
        let role = "privasys-platform:app:abc:approver";
        let p = oidc("user-1", &[role]);
        assert!(oidc_matches(&p, &claims("user-1", &[role])));
        assert!(!oidc_matches(&p, &claims("user-1", &[])));
    }

    #[test]
    fn role_only_matches_any_sub_holding_the_role() {
        let role = "privasys-platform:app:abc:approver";
        let p = oidc("", &[role]);
        assert!(oidc_matches(&p, &claims("user-1", &[role])));
        assert!(oidc_matches(&p, &claims("user-2", &[role])));
        assert!(!oidc_matches(&p, &claims("user-3", &["other:role"])));
    }

    #[test]
    fn role_only_with_no_roles_never_matches() {
        let p = oidc("", &[]);
        assert!(!oidc_matches(&p, &claims("user-1", &[])));
        assert!(!oidc_matches(&p, &claims("user-1", &["anything"])));
    }
}

#[cfg(test)]
mod approval_field_tests {
    use super::*;

    #[test]
    fn changing_approval_is_a_change_to_the_operation_rules() {
        let old: KeyPolicy = serde_json::from_value(serde_json::json!({
            "version": 1,
            "principals": {
                "owner": {"Oidc": {"issuer": "https://privasys.id", "sub": "alice", "required_roles": []}},
                "managers": [], "auditors": [], "tees": []
            },
            "operations": [],
            "mutability": {"owner_can": [], "manager_can": ["Lifecycle"], "immutable": []}
        }))
        .unwrap();
        let mut new = old.clone();
        new.approval = Some("none".into());
        assert_eq!(crate::mutability::diff_policy_fields(&old, &new), vec![crate::types::PolicyField::Operations]);
        // Neither a manager allowed only the lifecycle, nor an owner allowed
        // nothing, may flip it.
        assert!(evaluate_policy_update(&old, &new, CallerRole::Manager).is_err());
        assert!(evaluate_policy_update(&old, &new, CallerRole::Owner).is_err());
    }
}

#[cfg(test)]
mod measurement_match_tests {
    use super::*;
    use crate::quote::QuoteIdentity;

    fn tdx(mrtd: &str, rtmr1: &str, rtmr2: &str) -> QuoteIdentity {
        QuoteIdentity {
            tee: TeeType::Tdx,
            measurement: mrtd.into(),
            mrsigner: None,
            rtmr1: Some(rtmr1.into()),
            rtmr2: Some(rtmr2.into()),
        }
    }

    fn tdx_policy(mrtd: &str, rtmr1: &str, rtmr2: &str) -> Vec<Measurement> {
        vec![Measurement::Tdx {
            mrtd: mrtd.into(),
            rtmr1: rtmr1.into(),
            rtmr2: rtmr2.into(),
        }]
    }

    #[test]
    fn tdx_requires_mrtd_and_both_rtmrs() {
        let pol = tdx_policy("aa", "bb", "cc");
        assert!(measurement_matches(&tdx("aa", "bb", "cc"), &pol));
        // Same firmware MRTD but a different enclave-os-virtual build (RTMR1/2
        // differ) MUST be rejected — that is the whole point of this change.
        assert!(!measurement_matches(&tdx("aa", "xx", "yy"), &pol));
        assert!(!measurement_matches(&tdx("aa", "bb", "zz"), &pol)); // wrong rtmr2
        assert!(!measurement_matches(&tdx("aa", "zz", "cc"), &pol)); // wrong rtmr1
        assert!(!measurement_matches(&tdx("zz", "bb", "cc"), &pol)); // wrong mrtd
    }

    #[test]
    fn tdx_match_is_case_insensitive() {
        assert!(measurement_matches(&tdx("aa", "bb", "cc"), &tdx_policy("AA", "BB", "CC")));
    }

    #[test]
    fn tdx_quote_missing_rtmrs_is_rejected() {
        let pol = tdx_policy("aa", "bb", "cc");
        let mut id = tdx("aa", "bb", "cc");
        id.rtmr1 = None;
        assert!(!measurement_matches(&id, &pol));
    }

    #[test]
    fn or_across_allowed_builds_but_not_mixed() {
        // Promote window: old + new build both authorised.
        let pol = vec![
            Measurement::Tdx { mrtd: "aa".into(), rtmr1: "b1".into(), rtmr2: "c1".into() },
            Measurement::Tdx { mrtd: "aa".into(), rtmr1: "b2".into(), rtmr2: "c2".into() },
        ];
        assert!(measurement_matches(&tdx("aa", "b1", "c1"), &pol));
        assert!(measurement_matches(&tdx("aa", "b2", "c2"), &pol));
        // A frankenstein mix of the two builds' registers must not match.
        assert!(!measurement_matches(&tdx("aa", "b1", "c2"), &pol));
    }

    #[test]
    fn sgx_path_unaffected() {
        let pol = vec![Measurement::Mrenclave("dd".into())];
        let sgx = QuoteIdentity {
            tee: TeeType::Sgx,
            measurement: "dd".into(),
            mrsigner: None,
            rtmr1: None,
            rtmr2: None,
        };
        assert!(measurement_matches(&sgx, &pol));
        assert!(!measurement_matches(
            &QuoteIdentity {
                tee: TeeType::Sgx,
                measurement: "ee".into(),
                mrsigner: None,
                rtmr1: None,
                rtmr2: None
            },
            &pol
        ));
    }
}

#[cfg(test)]
mod auto_migrate_tests {
    use super::*;
    use crate::types::{
        AttestationProfile, AttestationServer, KeyPolicy, Lifecycle, Measurement, Mutability,
        OidRequirement, Principal, PrincipalSet,
    };

    fn profile(mrenclave: &str, code: &str, app_id: &str) -> AttestationProfile {
        AttestationProfile {
            name: format!("app:x / SGX ({})", mrenclave),
            measurements: vec![Measurement::Mrenclave(mrenclave.into())],
            attestation_servers: vec![AttestationServer {
                url: "https://as.privasys.org/verify".into(),
                pinned_spki_sha256_hex: None,
            }],
            required_oids: vec![
                OidRequirement {
                    oid: "1.3.6.1.4.1.65230.3.2".into(),
                    value: code.into(),
                },
                OidRequirement {
                    oid: "1.3.6.1.4.1.65230.3.6".into(),
                    value: app_id.into(),
                },
            ],
            acceptable_tcb_statuses: None,
            allowed_platform_ids: Vec::new(),
        }
    }

    #[test]
    fn hardware_pinning_is_never_a_runtime_roll() {
        // Wire formats §14: pinning, unpinning or moving hardware is the
        // owner's decision, never an auto-accepted runtime roll.
        let active = profile("aaaa", "code1", "aid1");
        let mut pinned = profile("bbbb", "code1", "aid1");
        pinned.allowed_platform_ids = vec!["aa11".into()];
        assert!(!runtime_only_delta(&pinned, &active));
        assert!(!runtime_only_delta(&active, &pinned));
        let mut active_pinned = profile("aaaa", "code1", "aid1");
        active_pinned.allowed_platform_ids = vec!["aa11".into()];
        let mut moved = profile("bbbb", "code1", "aid1");
        moved.allowed_platform_ids = vec!["bb22".into()];
        assert!(!runtime_only_delta(&moved, &active_pinned));
        // Same machines, new runtime: still a runtime roll.
        assert!(runtime_only_delta(&pinned, &active_pinned));
    }

    #[test]
    fn the_reported_platform_must_be_listed() {
        use enclave_os_egress::attestation::{platform_allowed, PlatformIdentity, VerifyResponse};
        let verdict = |platform: Option<PlatformIdentity>| {
            let mut v: VerifyResponse = serde_json::from_str(r#"{"success":true}"#).unwrap();
            v.platform = platform;
            v
        };
        let allowed = vec!["aabb".to_string()];
        let instance = PlatformIdentity { platform_instance_id: "AABB".into(), ppid: "ccdd".into(), ..Default::default() };
        let ppid_only = PlatformIdentity { ppid: "ccdd".into(), ..Default::default() };
        // No list: anything passes, even nothing.
        assert!(platform_allowed(&[], &[]).is_ok());
        assert!(platform_allowed(&[verdict(None)], &[]).is_ok());
        // The instance id wins over the PPID; the report is compared in lower case.
        assert!(platform_allowed(&[verdict(Some(instance.clone()))], &allowed).is_ok());
        assert!(platform_allowed(&[verdict(Some(ppid_only.clone()))], &allowed).is_err());
        assert!(platform_allowed(&[verdict(Some(ppid_only))], &["ccdd".to_string()]).is_ok());
        // No verdicts (a mock quote, or no server), no identity, or one server
        // of two reporting another machine: refused.
        assert!(platform_allowed(&[], &allowed).is_err());
        assert!(platform_allowed(&[verdict(None)], &allowed).is_err());
        assert!(platform_allowed(&[verdict(Some(PlatformIdentity::default()))], &allowed).is_err());
        let other = PlatformIdentity { platform_instance_id: "eeff".into(), ..Default::default() };
        assert!(platform_allowed(&[verdict(Some(instance)), verdict(Some(other))], &allowed).is_err());
        // The attestation server's JSON.
        let v: VerifyResponse = serde_json::from_str(
            r#"{"success":true,"platform":{"ppid":"11","platformInstanceId":"","fmspc":"x","chipId":""}}"#,
        )
        .unwrap();
        assert_eq!(v.platform.unwrap().id().as_deref(), Some("11"));
    }

    #[test]
    fn platform_ids_are_checked_when_written() {
        let mut p = profile("aaaa", "code1", "aid1");
        assert!(check_platform_ids(&p).is_ok());
        p.allowed_platform_ids = vec!["00ff".into(), "a".repeat(128)];
        assert!(check_platform_ids(&p).is_ok());
        for bad in ["", "0", "AB", "0g", "abc", &"a".repeat(130)] {
            p.allowed_platform_ids = vec![bad.to_string()];
            assert!(check_platform_ids(&p).is_err(), "{bad:?}");
        }
        p.allowed_platform_ids = vec!["00ff".into(), "00ff".into()];
        assert!(check_platform_ids(&p).unwrap_err().contains("twice"));
        p.allowed_platform_ids = (0..65).map(|i| format!("{i:04x}")).collect();
        assert!(check_platform_ids(&p).is_err());
    }

    #[test]
    fn an_attestation_server_spki_pin_is_refused_when_written() {
        // Security sweep 2026-12-01: the vault does not check the pin, so a
        // policy may not set it.
        let mut p = profile("aaaa", "code1", "aid1");
        assert!(check_platform_ids(&p).is_ok());
        p.attestation_servers[0].pinned_spki_sha256_hex = Some("ab".repeat(32));
        assert!(check_platform_ids(&p).unwrap_err().contains("pinned_spki_sha256_hex"));
    }

    #[test]
    fn the_profile_digest_is_unchanged_without_pinning() {
        let p = profile("aaaa", "code1", "aid1");
        let before = profile_binding_digest(&p);
        let mut pinned = p.clone();
        pinned.allowed_platform_ids = vec!["aa11".into()];
        assert_ne!(profile_binding_digest(&pinned), before);
        // Absent from the stored form when empty.
        let v = serde_json::to_value(&p).unwrap();
        assert!(v.get("allowed_platform_ids").is_none());
        assert_eq!(serde_json::to_value(&pinned).unwrap()["allowed_platform_ids"], serde_json::json!(["aa11"]));
    }

    fn tdx_profile(mrtd: &str, r1: &str, r2: &str, code: &str) -> AttestationProfile {
        let mut p = profile("unused", code, "aid");
        p.measurements = vec![Measurement::Tdx {
            mrtd: mrtd.into(),
            rtmr1: r1.into(),
            rtmr2: r2.into(),
        }];
        p
    }

    #[test]
    fn accepts_runtime_only_change() {
        let active = profile("aaaa", "code1", "aid1");
        let staged = profile("bbbb", "code1", "aid1");
        assert!(runtime_only_delta(&staged, &active));
        // Name is advisory and ignored — already differs in the fixtures.
    }

    #[test]
    fn rejects_tcb_set_change_as_runtime_only() {
        let active = profile("aaaa", "code1", "aid1");
        // Opting a profile into TCB enforcement (or relaxing/tightening the
        // set) is a policy change, never an auto-acceptable runtime roll.
        let mut opted = profile("bbbb", "code1", "aid1");
        opted.acceptable_tcb_statuses =
            Some(vec!["ConfigurationAndSWHardeningNeeded".into()]);
        assert!(!runtime_only_delta(&opted, &active));
        // Same set (order-insensitive) still qualifies.
        let mut active2 = profile("aaaa", "code1", "aid1");
        active2.acceptable_tcb_statuses =
            Some(vec!["OutOfDate".into(), "ConfigurationNeeded".into()]);
        let mut staged2 = profile("bbbb", "code1", "aid1");
        staged2.acceptable_tcb_statuses =
            Some(vec!["ConfigurationNeeded".into(), "OutOfDate".into()]);
        assert!(runtime_only_delta(&staged2, &active2));
    }

    #[test]
    fn tcb_status_gate() {
        use enclave_os_egress::attestation::tcb_status_acceptable;
        let strict: Vec<String> = vec![];
        let relax = vec!["ConfigurationAndSWHardeningNeeded".to_string()];
        // Legacy policy (None): no enforcement — anything but Revoked passes.
        assert!(tcb_status_acceptable("ConfigurationAndSWHardeningNeeded", None));
        assert!(tcb_status_acceptable("OutOfDate", None));
        // …but Revoked always fails, opt-in or not.
        assert!(!tcb_status_acceptable("Revoked", None));
        // Empty status (server did not derive one) is accepted for compat.
        assert!(tcb_status_acceptable("", Some(&strict)));
        // Secure floor always passes under enforcement.
        assert!(tcb_status_acceptable("UpToDate", Some(&strict)));
        assert!(tcb_status_acceptable("SWHardeningNeeded", Some(&strict)));
        // Outside the floor: rejected under strict floor-only…
        assert!(!tcb_status_acceptable("ConfigurationAndSWHardeningNeeded", Some(&strict)));
        assert!(!tcb_status_acceptable("OutOfDate", Some(&strict)));
        // …accepted only when explicitly listed…
        assert!(tcb_status_acceptable("ConfigurationAndSWHardeningNeeded", Some(&relax)));
        // …and one relaxation never implies another.
        assert!(!tcb_status_acceptable("OutOfDate", Some(&relax)));
        // Revoked is non-overridable, even if a policy lists it.
        let evil = vec!["Revoked".to_string()];
        assert!(!tcb_status_acceptable("Revoked", Some(&evil)));
    }

    #[test]
    fn rejects_code_or_app_id_change() {
        let active = profile("aaaa", "code1", "aid1");
        assert!(!runtime_only_delta(&profile("bbbb", "code2", "aid1"), &active));
        assert!(!runtime_only_delta(&profile("bbbb", "code1", "aid2"), &active));
        // Dropping an OID entirely is also not a runtime-only delta.
        let mut dropped = profile("bbbb", "code1", "aid1");
        dropped.required_oids.pop();
        assert!(!runtime_only_delta(&dropped, &active));
        // Adding an extra OID is a strengthening — still not auto-acceptable
        // (the platform must not author policy semantics on its own).
        let mut added = profile("bbbb", "code1", "aid1");
        added.required_oids.push(OidRequirement {
            oid: "1.3.6.1.4.1.65230.3.1".into(),
            value: "cfg".into(),
        });
        assert!(!runtime_only_delta(&added, &active));
    }

    #[test]
    fn rejects_identical_and_cross_family_and_server_changes() {
        let active = profile("aaaa", "code1", "aid1");
        // Identical profile is a re-stage, not a migration.
        assert!(!runtime_only_delta(&profile("aaaa", "code1", "aid1"), &active));
        // SGX -> TDX is never a runtime roll.
        assert!(!runtime_only_delta(&tdx_profile("m", "r1", "r2", "code1"), &active));
        // Changing the attestation server is a trust change, not a runtime roll.
        let mut moved = profile("bbbb", "code1", "aid1");
        moved.attestation_servers[0].url = "https://evil.example/verify".into();
        assert!(!runtime_only_delta(&moved, &active));
        // Empty measurement lists never qualify.
        let mut empty = profile("bbbb", "code1", "aid1");
        empty.measurements.clear();
        assert!(!runtime_only_delta(&empty, &active));
    }

    #[test]
    fn accepts_tdx_runtime_roll() {
        let active = tdx_profile("m1", "r1", "r2", "img1");
        assert!(runtime_only_delta(&tdx_profile("m2", "x1", "x2", "img1"), &active));
        assert!(!runtime_only_delta(&tdx_profile("m2", "x1", "x2", "img2"), &active));
    }

    fn policy_with_auto(auto: bool) -> KeyPolicy {
        KeyPolicy {
            version: 1,
            principals: PrincipalSet {
                owner: Principal::Oidc {
                    issuer: "https://privasys.id".into(),
                    sub: "owner".into(),
                    required_roles: vec![],
                    provider: None,
                },
                managers: vec![],
                auditors: vec![],
                tees: vec![],
            },
            operations: vec![],
            mutability: Mutability::default(),
            lifecycle: Lifecycle {
                ttl_seconds: 0,
                auto_migrate_to_next_attestation_profile: auto,
            },
            approval: None,
            providers: Vec::new(),
        }
    }

    // Security 2026-12-02: a promote must not switch the attestation server or
    // the TCB rules unseen, since the promote binding does not cover them.
    #[test]
    fn a_staged_build_keeps_the_keys_attestation_trust() {
        let mut policy = policy_with_auto(false);
        // No accepted build yet: the first one is a rules change, never a stage.
        assert!(keeps_key_trust(&profile("bbbb", "c", "a"), &policy).is_err());
        policy.principals.tees.push(Principal::Tee(profile("aaaa", "c", "a")));
        // A new measurement under the same server and TCB rules is fine.
        assert!(keeps_key_trust(&profile("bbbb", "c2", "a"), &policy).is_ok());
        // Another server, an extra server, or a pinned SPKI: refused.
        let mut other = profile("bbbb", "c", "a");
        other.attestation_servers[0].url = "https://attacker.example/verify".into();
        assert!(keeps_key_trust(&other, &policy).is_err());
        let mut extra = profile("bbbb", "c", "a");
        extra.attestation_servers.push(AttestationServer { url: "https://attacker.example/verify".into(), pinned_spki_sha256_hex: None });
        assert!(keeps_key_trust(&extra, &policy).is_err());
        let mut pinned = profile("bbbb", "c", "a");
        pinned.attestation_servers[0].pinned_spki_sha256_hex = Some("00".repeat(32));
        assert!(keeps_key_trust(&pinned, &policy).is_err());
        // A TCB rule added or dropped: refused.
        let mut tcb = profile("bbbb", "c", "a");
        tcb.acceptable_tcb_statuses = Some(vec![]);
        assert!(keeps_key_trust(&tcb, &policy).is_err());
        // With two accepted builds, matching either one is enough.
        let mut armed = profile("cccc", "c", "a");
        armed.acceptable_tcb_statuses = Some(vec![]);
        policy.principals.tees.push(Principal::Tee(armed));
        assert!(keeps_key_trust(&tcb, &policy).is_ok());
    }

    #[test]
    fn auto_migrate_flag_is_owner_only_to_change() {
        let off = policy_with_auto(false);
        let on = policy_with_auto(true);
        // Owner may flip it either way (Lifecycle is in owner_can by default).
        assert!(evaluate_policy_update(&off, &on, CallerRole::Owner).is_ok());
        assert!(evaluate_policy_update(&on, &off, CallerRole::Owner).is_ok());
        // A manager may not, even when Mutability delegates Lifecycle.
        let mut off_delegated = policy_with_auto(false);
        off_delegated
            .mutability
            .manager_can
            .push(crate::types::PolicyField::Lifecycle);
        let mut on_delegated = policy_with_auto(true);
        on_delegated
            .mutability
            .manager_can
            .push(crate::types::PolicyField::Lifecycle);
        let err = evaluate_policy_update(&off_delegated, &on_delegated, CallerRole::Manager)
            .unwrap_err();
        assert!(err.contains("only be changed by the key owner"), "{err}");
        // The same delegated manager may still change the TTL.
        let mut ttl_changed = off_delegated.clone();
        ttl_changed.lifecycle.ttl_seconds = 1234;
        assert!(evaluate_policy_update(&off_delegated, &ttl_changed, CallerRole::Manager).is_ok());
    }
}
