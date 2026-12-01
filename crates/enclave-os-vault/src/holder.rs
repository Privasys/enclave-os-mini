// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Pinned wallet holders in the vault (wire formats §7, §13): the stored
//! holder records, the two requests that deliver and read them, the
//! write-time checks on policies that name holders, and the `Approvals`
//! condition's check of phone approvals.
//!
//! The record logic itself is the pure `enclave-os-holder` crate; this module
//! keeps the records sealed, one per `holder_id`, and builds the binding v2
//! text each phone approval signs.

use std::collections::BTreeSet;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use enclave_os_holder::{HolderRecord, SignedStatement};
use enclave_os_kvstore::SealedKvStore;


use crate::types::{
    Condition, KeyPolicy, Principal, PrincipalRef, VaultResponse,
};

fn holder_key(holder_id: &str) -> Vec<u8> {
    format!("holder:{holder_id}").into_bytes()
}

/// Marks a holder that some key's policy on this vault has named. Only such
/// a holder's record may be delivered on its own (§13.5): keys are created
/// under the control plane's grants, so the number of holders a vault keeps
/// records for is bounded by its keys.
fn named_key(holder_id: &str) -> Vec<u8> {
    format!("holder-named:{holder_id}").into_bytes()
}

/// Notes every holder `policy` names. Called whenever a key record is saved;
/// a holder once named stays noted.
pub(crate) fn note_named(store: &SealedKvStore, policy: &KeyPolicy) -> Result<(), String> {
    let people = core::iter::once(&policy.principals.owner)
        .chain(&policy.principals.managers)
        .chain(&policy.principals.auditors);
    for p in people {
        if let Principal::Holder { holder_id } = p {
            let k = named_key(holder_id);
            if store.get(&k).map_err(|e| format!("kv get failed: {e}"))?.is_none() {
                store.put(&k, b"1").map_err(|e| format!("kv put failed: {e}"))?;
            }
        }
    }
    Ok(())
}

fn is_named(holder_id: &str) -> Result<bool, String> {
    let kv = enclave_os_kvstore::kv_store().ok_or_else(|| "kv store not initialised".to_string())?;
    let store = kv.lock().map_err(|_| "kv store lock poisoned".to_string())?;
    Ok(store
        .get(&named_key(holder_id))
        .map_err(|e| format!("kv get failed: {e}"))?
        .is_some())
}

fn load(store: &SealedKvStore, holder_id: &str) -> Result<Option<HolderRecord>, String> {
    match store
        .get(&holder_key(holder_id))
        .map_err(|e| format!("kv get failed: {e}"))?
    {
        Some(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("corrupt holder record: {e}")),
        None => Ok(None),
    }
}

/// Apply `statements` to the stored record of `holder_id` (creating it), save
/// it if anything was added, and return it. A statement that is already known
/// is skipped; an invalid one fails the whole call, leaving the store as it
/// was.
pub(crate) fn put(holder_id: &str, statements: &[SignedStatement]) -> Result<HolderRecord, String> {
    let kv = enclave_os_kvstore::kv_store().ok_or_else(|| "kv store not initialised".to_string())?;
    let store = kv.lock().map_err(|_| "kv store lock poisoned".to_string())?;
    let mut record = match load(&store, holder_id)? {
        Some(r) => r,
        None => HolderRecord::new(holder_id)?,
    };
    let mut changed = false;
    if !statements.is_empty() {
        // Trusted time: when this vault received them (the branch window).
        let now = crate::now_secs().ok_or_else(|| crate::NO_TRUSTED_TIME.to_string())?;
        for s in statements {
            changed |= record.apply(s, now)?;
        }
    }
    if changed {
        let bytes = serde_json::to_vec(&record).map_err(|e| format!("serialise holder record: {e}"))?;
        store
            .put(&holder_key(holder_id), &bytes)
            .map_err(|e| format!("kv put failed: {e}"))?;
    }
    Ok(record)
}

fn record_response(record: &HolderRecord) -> VaultResponse {
    match record.resolve() {
        Ok(r) => VaultResponse::HolderRecord {
            holder_id: record.holder_id.clone(),
            head: r.map(|r| r.head().to_string()),
            statements: record
                .statements
                .iter()
                .map(|s| SignedStatement {
                    text: s.text.clone(),
                    signature: s.signature.clone(),
                })
                .collect(),
        },
        Err(e) => VaultResponse::Error(e),
    }
}

/// `PutHolderStatements` (wire formats §13.5).
pub(crate) fn handle_put(
    holder_id: &str,
    statements: &[SignedStatement],
    ctx: &enclave_os_common::modules::RequestContext,
) -> VaultResponse {
    if statements.is_empty() {
        return VaultResponse::Error("PutHolderStatements names no statements".into());
    }
    // A signed-in caller, for a holder some key here names (§13.5).
    if ctx.oidc_claims.is_none() {
        return VaultResponse::Error("PutHolderStatements needs a signed-in caller".into());
    }
    match is_named(holder_id) {
        Ok(true) => {}
        Ok(false) => {
            return VaultResponse::Error(
                "no key on this vault names this holder: add it to a key's policy first".into(),
            )
        }
        Err(e) => return VaultResponse::Error(e),
    }
    match put(holder_id, statements) {
        Ok(record) => record_response(&record),
        Err(e) => VaultResponse::Error(e),
    }
}

/// `GetHolderRecord` (wire formats §13.5).
pub(crate) fn handle_get(holder_id: &str) -> VaultResponse {
    match put(holder_id, &[]) {
        Ok(record) => record_response(&record),
        Err(e) => VaultResponse::Error(e),
    }
}

// ---------------------------------------------------------------------------
//  Write-time checks (wire formats §13.1, §13.2, §15.2, §15.5)
// ---------------------------------------------------------------------------

/// A pinned approver (a holder or a credential) whose approval a rule
/// requires also guards every change of the rules (§13.8): every rule that
/// lets a person `UpdatePolicy` has an `Approvals` condition naming it.
/// Otherwise a sign-in alone could change the rules and drop the pin, and
/// pinning would protect nothing.
fn check_guards_rule_changes(policy: &KeyPolicy) -> Result<(), String> {
    use crate::types::Operation;
    let pinned = |r: &PrincipalRef| {
        matches!(slot(policy, *r), Some(Principal::Holder { .. }) | Some(Principal::Credential(_)))
    };
    let approvals_from = |rule: &crate::types::OperationRule| -> BTreeSet<String> {
        rule.requires
            .iter()
            .filter_map(|c| match c {
                Condition::Approvals { from, .. } => Some(from),
                _ => None,
            })
            .flatten()
            .filter(|r| pinned(r))
            .map(|r| format!("{r:?}"))
            .collect()
    };
    let used: BTreeSet<String> = policy.operations.iter().flat_map(approvals_from).collect();
    if used.is_empty() {
        return Ok(());
    }
    for (i, rule) in policy.operations.iter().enumerate() {
        let person = rule
            .principals
            .iter()
            .any(|p| matches!(p, PrincipalRef::Owner | PrincipalRef::Manager(_) | PrincipalRef::Auditor(_)));
        if !person || !rule.ops.contains(&Operation::UpdatePolicy) {
            continue;
        }
        let here = approvals_from(rule);
        if let Some(missing) = used.iter().find(|r| !here.contains(*r)) {
            return Err(format!(
                "rule {i} lets a person change the rules without the approval of {missing}, \
                 whose approval another rule requires: a pinned approver must also approve rule changes"
            ));
        }
    }
    Ok(())
}

fn slot(policy: &KeyPolicy, r: PrincipalRef) -> Option<&Principal> {
    crate::approvals::slot(policy, r)
}

fn check_holder_id(id: &str) -> Result<(), String> {
    if id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(format!("holder_id {id:?} is not 64 lower-case hex digits"))
    }
}

/// A pinned credential's fields, as §15.5 requires them.
fn check_credential(c: &crate::types::CredentialPrincipal) -> Result<(), String> {
    match URL_SAFE_NO_PAD.decode(&c.credential_id) {
        Ok(b) if !b.is_empty() && b.len() <= 1023 => {}
        _ => return Err("a credential_id is 1 to 1023 bytes, base64url".into()),
    }
    crate::approvals::cose_key(&c.public_key)?;
    if c.rp_id.is_empty() || c.rp_id.contains('/') || c.rp_id.contains('\n') {
        return Err("a credential's rp_id is a host name".into());
    }
    if c.origins.is_empty() || c.origins.len() > 8 {
        return Err("a credential names 1 to 8 approval page origins".into());
    }
    for o in &c.origins {
        let host = o.strip_prefix("https://").ok_or("a credential's origins are https")?;
        if host.is_empty() || host.contains('/') {
            return Err(format!("origin {o:?} is not https://<host>"));
        }
    }
    if c.label.len() > 128 || c.label.contains('\n') {
        return Err("a credential's label is one line of at most 128 bytes".into());
    }
    Ok(())
}

/// The write-time checks on who sits where and who may approve (wire formats
/// §13.1, §13.2, §15.2, §15.4, §15.5). A policy that names no provider, holder,
/// credential or `Approvals` condition passes unchanged.
pub fn check_policy(policy: &KeyPolicy) -> Result<(), String> {
    crate::providers::check_providers(policy)?;
    for p in &policy.principals.tees {
        if !matches!(p, Principal::Tee(_)) {
            return Err("only Tee principals sit in tees".into());
        }
    }
    // Who calls for a key a holder owns is not decided (§13.1): not yet. A
    // credential never calls, so it never owns.
    if matches!(policy.principals.owner, Principal::Holder { .. } | Principal::Credential(_)) {
        return Err("a Holder or a Credential may not own a key: name it as a manager".into());
    }
    let has_providers = !policy.providers.is_empty();
    let people = core::iter::once(&policy.principals.owner)
        .chain(&policy.principals.managers)
        .chain(&policy.principals.auditors);
    for p in people {
        match p {
            Principal::Holder { holder_id } => check_holder_id(holder_id)?,
            Principal::Credential(c) => {
                check_credential(c)?;
                if let Some(by) = &c.enrolled_by {
                    if policy.providers.get(by.provider as usize).is_none() || by.sub.is_empty() {
                        return Err("a credential's enrolled_by names a provider of the key and a subject".into());
                    }
                }
            }
            Principal::Oidc { provider: Some(i), issuer, .. } => {
                if policy.providers.get(*i as usize).is_none() {
                    return Err(format!("a principal names provider {i}, which the key does not list"));
                }
                if !issuer.is_empty() {
                    return Err("a principal at one of the key's providers names no issuer".into());
                }
            }
            Principal::Oidc { provider: None, .. } if has_providers => {
                return Err("a key that lists providers names each principal's provider by index".into());
            }
            Principal::Oidc { provider: None, .. } | Principal::Tee(_) => {}
        }
    }
    // A credential is pinned once.
    let ids: Vec<&str> = policy
        .principals
        .managers
        .iter()
        .chain(&policy.principals.auditors)
        .filter_map(|p| match p {
            Principal::Credential(c) => Some(c.credential_id.as_str()),
            _ => None,
        })
        .collect();
    if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err("a credential is pinned twice".into());
    }
    check_guards_rule_changes(policy)?;
    for rule in &policy.operations {
        for c in &rule.requires {
            match c {
                // A step-up reads the default provider's token; a key with its
                // own providers asks for consent with Approvals (wire formats §15.4).
                Condition::OidcStepUp { .. } if has_providers => {
                    return Err("a key that lists providers asks for consent with Approvals, not OidcStepUp".into());
                }
                Condition::OidcStepUp { .. } => {}
                Condition::Approvals {
                    from,
                    min_distinct,
                    distinct_from_proposer: _,
                } => {
                    if from.is_empty() {
                        return Err("an Approvals condition names no approver".into());
                    }
                    let distinct: BTreeSet<String> = from.iter().map(|r| format!("{r:?}")).collect();
                    if distinct.len() != from.len() {
                        return Err("an Approvals condition names an approver twice".into());
                    }
                    for r in from {
                        match slot(policy, *r) {
                            Some(p) if crate::approvals::slot_can_consent(policy, p) => {}
                            Some(_) => {
                                return Err(format!(
                                    "Approvals from {r:?}: this slot cannot consent (a provider that \
                                     does not bind operations identifies people; they approve with a \
                                     pinned credential)"
                                ))
                            }
                            None => return Err(format!("Approvals from {r:?}: no such person slot")),
                        }
                    }
                    if *min_distinct == 0 || *min_distinct as usize > from.len() {
                        return Err(
                            "Approvals min_distinct must be at least 1 and at most the number of approvers".into(),
                        );
                    }
                }
            }
        }
    }
    Ok(())
}
