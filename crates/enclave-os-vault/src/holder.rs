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

use crate::policy::OpBinding;
use crate::types::{
    ApprovalEntry, ApprovalProof, Condition, KeyPolicy, Principal, PrincipalRef, VaultResponse,
};

fn holder_key(holder_id: &str) -> Vec<u8> {
    format!("holder:{holder_id}").into_bytes()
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
    for s in statements {
        changed |= record.apply(s)?;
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
pub(crate) fn handle_put(holder_id: &str, statements: &[SignedStatement]) -> VaultResponse {
    if statements.is_empty() {
        return VaultResponse::Error("PutHolderStatements names no statements".into());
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
//  Write-time checks (wire formats §13.1, §13.2)
// ---------------------------------------------------------------------------

/// The principal a person slot names, if the slot exists.
fn slot(policy: &KeyPolicy, r: PrincipalRef) -> Option<&Principal> {
    match r {
        PrincipalRef::Owner => Some(&policy.principals.owner),
        PrincipalRef::Manager(i) => policy.principals.managers.get(i as usize),
        PrincipalRef::Auditor(i) => policy.principals.auditors.get(i as usize),
        PrincipalRef::Tee(_) | PrincipalRef::AnyTee => None,
    }
}

fn check_holder_id(id: &str) -> Result<(), String> {
    if id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(format!("holder_id {id:?} is not 64 lower-case hex digits"))
    }
}

/// Refuse a policy that places a holder or an `Approvals` condition where this
/// build cannot check it. A policy that names neither passes unchanged.
pub fn check_policy(policy: &KeyPolicy) -> Result<(), String> {
    for p in &policy.principals.tees {
        if matches!(p, Principal::Holder { .. }) {
            return Err("a Holder principal may sit only in owner, managers or auditors".into());
        }
    }
    let people = core::iter::once(&policy.principals.owner)
        .chain(&policy.principals.managers)
        .chain(&policy.principals.auditors);
    for p in people {
        if let Principal::Holder { holder_id } = p {
            check_holder_id(holder_id)?;
        }
    }
    for rule in &policy.operations {
        for c in &rule.requires {
            let Condition::Approvals {
                from,
                min_distinct,
                distinct_from_proposer,
            } = c
            else {
                continue;
            };
            if from.is_empty() {
                return Err("an Approvals condition names no approver".into());
            }
            let distinct: BTreeSet<String> = from.iter().map(|r| format!("{r:?}")).collect();
            if distinct.len() != from.len() {
                return Err("an Approvals condition names an approver twice".into());
            }
            for r in from {
                match slot(policy, *r) {
                    Some(Principal::Holder { .. }) => {}
                    Some(_) => {
                        return Err(format!(
                            "Approvals from {r:?}: this build checks approvals from Holder principals only"
                        ))
                    }
                    None => return Err(format!("Approvals from {r:?}: no such person slot")),
                }
            }
            if *min_distinct == 0 || *min_distinct as usize > from.len() {
                return Err("Approvals min_distinct must be at least 1 and at most the number of approvers".into());
            }
            if *distinct_from_proposer {
                return Err("Approvals distinct_from_proposer is not supported yet: set it to false".into());
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
//  The Approvals condition (wire formats §13.4)
// ---------------------------------------------------------------------------

/// Check an `Approvals` condition against the proofs the request carries.
/// Each valid proof for a slot in `from` counts once; the condition holds when
/// at least `min_distinct` slots have one. Each counted proof is spent.
pub(crate) fn check_approvals(
    policy: &KeyPolicy,
    from: &[PrincipalRef],
    min_distinct: u32,
    handle: &str,
    op_binding: Option<&OpBinding>,
    now: u64,
) -> Result<(), String> {
    let binding = op_binding.ok_or("Approvals: this operation carries no binding")?;
    let v2 = binding
        .v2
        .as_ref()
        .ok_or("Approvals: this operation has no binding v2 form")?;
    let members = v2
        .members
        .as_ref()
        .ok_or("Approvals: the request must name its members")?;
    let target = v2.target.as_ref().map_err(|e| format!("Approvals: {e}"))?;
    let (_, own, _) = crate::v2::own_identity()?;
    crate::v2::check_members(members, &own)?;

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
        match check_one(policy, entry, members, v2.op, handle, target, binding.policy_version, now) {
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
        if reasons.is_empty() {
            String::new()
        } else {
            format!(" ({})", reasons.join("; "))
        }
    ))
}

#[allow(clippy::too_many_arguments)]
fn check_one(
    policy: &KeyPolicy,
    entry: &ApprovalEntry,
    members: &[String],
    op: &str,
    handle: &str,
    target: &str,
    policy_version: u32,
    now: u64,
) -> Result<(), String> {
    let Some(Principal::Holder { holder_id }) = slot(policy, entry.approver) else {
        return Err("the slot holds no Holder".into());
    };
    let ApprovalProof::Holder(p) = &entry.proof;
    if now > p.exp || p.exp > now.saturating_add(crate::v2::max_lifetime(op)) {
        return Err("approval expiry out of range".into());
    }
    match URL_SAFE_NO_PAD.decode(&p.nonce) {
        Ok(n) if n.len() == 16 => {}
        _ => return Err("nonce is not 16 bytes, base64url".into()),
    }
    for (name, value) in [
        ("handle", handle),
        ("target", target),
        ("holder_head", p.holder_head.as_str()),
        ("nonce", p.nonce.as_str()),
    ] {
        crate::v2::check_line(name, value)?;
    }
    // The tail it carries first, so a vault that is behind learns the head.
    let record = put(holder_id, &p.statements)?;
    let text = crate::v2::binding_v2_text(
        members,
        op,
        handle,
        target,
        policy_version,
        holder_id,
        &p.holder_head,
        &p.nonce,
        p.exp,
    );
    record.verify_approval(&p.device_id, &p.holder_head, &text, &p.signature)?;
    if !crate::v2::spend_binding(&text, p.exp, now) {
        return Err("this approval was already used".into());
    }
    Ok(())
}
