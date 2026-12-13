// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Anchor keys: a version and a hash one app's enclave advances by
//! compare-and-set, kept whole on every member of a group.
//!
//! A member starts every run unsynced (the flag lives in memory, so a member
//! restored from an older copy of its data starts unsynced too). While
//! unsynced it answers no read. It becomes synced when it creates the anchor
//! (at its genesis), or when the anchor's enclave
//! advances it from its exact state, or brings it up to a quorum's state
//! with a sync that never moves it backwards. The client counts only synced
//! members toward a read quorum.

use super::*;
use crate::anchor_state::{advance, sync, Advance, AnchorState, Sync};
use std::collections::BTreeSet;
use std::sync::Mutex;

static SYNCED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn is_synced(handle: &str) -> bool {
    SYNCED.lock().map(|s| s.contains(handle)).unwrap_or(false)
}

pub(crate) fn mark_synced(handle: &str) {
    if let Ok(mut s) = SYNCED.lock() {
        s.insert(handle.to_string());
    }
}

fn state(s: AnchorState) -> VaultResponse {
    VaultResponse::AnchorState { version: s.version, hash_b64: URL_SAFE_NO_PAD.encode(s.hash) }
}

fn refused(code: &str, s: AnchorState) -> VaultResponse {
    VaultResponse::AnchorRefused {
        code: code.to_string(),
        version: s.version,
        hash_b64: URL_SAFE_NO_PAD.encode(s.hash),
    }
}

fn hash32(b64: &str, what: &str) -> Result<[u8; 32], VaultResponse> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| VaultResponse::Error(format!("{what}: bad base64: {e}")))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| VaultResponse::Error(format!("{what}: a hash is 32 bytes, not {}", bytes.len())))
}

fn load(handle: &str, op: Operation, ctx: &RequestContext) -> Result<(KeyRecord, AnchorState), VaultResponse> {
    let record = require_op(handle, op, KeyType::Anchor, ctx)?;
    let s = AnchorState::decode(&record.material).map_err(VaultResponse::Error)?;
    Ok((record, s))
}

fn store(record: &mut KeyRecord, s: AnchorState, op: &str, ctx: &RequestContext) -> Result<(), VaultResponse> {
    record.material = s.encode();
    audit_and_save(record, op, &caller_str(ctx), AuditDecision::Allowed, &format!("version {}", s.version))
}

pub(crate) fn handle_read(handle: &str, ctx: &RequestContext) -> VaultResponse {
    let (_, s) = match load(handle, Operation::ReadAnchor, ctx) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !is_synced(handle) {
        return refused("anchor_unsynced", s);
    }
    state(s)
}

pub(crate) fn handle_advance(
    handle: &str,
    from: u64,
    prev_b64: &str,
    next_b64: &str,
    ctx: &RequestContext,
) -> VaultResponse {
    let (prev, next) = match (hash32(prev_b64, "prev_hash"), hash32(next_b64, "next_hash")) {
        (Ok(p), Ok(n)) => (p, n),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let (mut record, s) = match load(handle, Operation::AdvanceAnchor, ctx) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match advance(s, from, &prev, &next) {
        // Only an advance from the exact stored state makes this member
        // synced: it proves the writer's view and this copy agree.
        Advance::Advanced(n) => match store(&mut record, n, "AdvanceAnchor", ctx) {
            Ok(()) => {
                mark_synced(handle);
                state(n)
            }
            Err(e) => e,
        },
        Advance::AlreadyThere(n) => state(n),
        Advance::Mismatch(cur) => refused("anchor_mismatch", cur),
    }
}

pub(crate) fn handle_sync(handle: &str, version: u64, hash_b64: &str, ctx: &RequestContext) -> VaultResponse {
    let hash = match hash32(hash_b64, "hash") {
        Ok(h) => h,
        Err(e) => return e,
    };
    let (mut record, s) = match load(handle, Operation::SyncAnchor, ctx) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match sync(s, AnchorState { version, hash }) {
        Sync::Accepted(n) => {
            if n != s {
                if let Err(e) = store(&mut record, n, "SyncAnchor", ctx) {
                    return e;
                }
            }
            mark_synced(handle);
            state(n)
        }
        Sync::Conflict(cur) => refused("anchor_conflict", cur),
        Sync::Stale(cur) => refused("anchor_stale_sync", cur),
    }
}

/// Retire enclave `index` of an anchor or an F5 key: the promote rule (the
/// owner's step-up) bound to the retired profile, never the last one.
pub(crate) fn handle_retire_tee(
    handle: &str,
    index: u32,
    binding: Option<crate::types::BindingV2Request>,
    ctx: &RequestContext,
) -> VaultResponse {
    let mut record = match load_for(handle, ctx) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let caller = caller_str(ctx);
    if !crate::anchor_state::release_bound(record.key_type, handle) {
        return VaultResponse::Error("only anchors and F5 keys retire an enclave".into());
    }
    let i = index as usize;
    let digest = match record.policy.principals.tees.get(i) {
        Some(crate::types::Principal::Tee(p)) => crate::policy::profile_binding_digest(p),
        _ => return VaultResponse::Error(format!("no enclave at index {index}")),
    };
    let op_binding = crate::policy::OpBinding {
        policy_version: record.policy_version,
        v2: Some(crate::policy::OpBindingV2::from_request("retire_tee", Ok(digest), binding)),
    };
    if let Err(e) = evaluate_op(&record.policy, Operation::PromoteProfile, handle, ctx, Some(&op_binding)) {
        let _ = audit_denial(ctx, &mut record, "RetireTee", &caller, AuditDecision::Denied, &e);
        return VaultResponse::Error(e);
    }
    if let Err(e) = crate::anchor_state::check_retire(&record.policy, i) {
        let _ = audit_denial(ctx, &mut record, "RetireTee", &caller, AuditDecision::Denied, &e);
        return VaultResponse::Error(e);
    }
    record.policy.principals.tees.remove(i);
    record.policy_version = record.policy_version.saturating_add(1);
    if let Err(e) = audit_and_save(&mut record, "RetireTee", &caller, AuditDecision::Allowed, &format!("tees[{index}]")) {
        return e;
    }
    VaultResponse::PolicyUpdated { policy_version: record.policy_version }
}

/// Whether a widening change must wait: a carry freeze holds on `record`.
pub(crate) fn refuse_widening(record: &KeyRecord) -> Result<(), String> {
    let Some(now) = now_secs() else {
        return Err(NO_TRUSTED_TIME.into());
    };
    if crate::carry_freeze::in_force(record.carry_freeze, record.policy_version, now) {
        return Err(crate::carry_freeze::FROZEN.into());
    }
    Ok(())
}

/// Freeze a key against widening while its enclave carries it: allowed to a
/// caller the key lets read it (ExportKey), audited.
pub(crate) fn handle_freeze_for_carry(handle: &str, policy_version: u32, seconds: u64, ctx: &RequestContext) -> VaultResponse {
    let Some(now) = now_secs() else {
        return VaultResponse::Error(NO_TRUSTED_TIME.into());
    };
    let mut record = match load_for(handle, ctx) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let caller = caller_str(ctx);
    if let Err(e) = evaluate_op(&record.policy, Operation::ExportKey, handle, ctx, None) {
        let _ = audit_denial(ctx, &mut record, "FreezeForCarry", &caller, AuditDecision::Denied, &e);
        return VaultResponse::Error(e);
    }
    match crate::carry_freeze::start(record.carry_freeze, record.policy_version, &record.carry_freezes_started, now, policy_version, seconds) {
        Ok((freeze, started)) => {
            record.carry_freeze = Some(freeze);
            record.carry_freezes_started = started;
            if let Err(e) = audit_and_save(&mut record, "FreezeForCarry", &caller, AuditDecision::Allowed, &format!("version {} until {}", freeze.policy_version, freeze.until)) {
                return e;
            }
            VaultResponse::CarryFrozen { policy_version: freeze.policy_version, until: freeze.until }
        }
        Err(e) => {
            let _ = audit_denial(ctx, &mut record, "FreezeForCarry", &caller, AuditDecision::Denied, &e);
            VaultResponse::Error(e)
        }
    }
}

/// Discard a carried key that is still unused, for its own enclave, when the
/// source changed during the carry.
pub(crate) fn handle_discard_carry(handle: &str, ctx: &RequestContext) -> VaultResponse {
    let Some(now) = now_secs() else {
        return VaultResponse::Error(NO_TRUSTED_TIME.into());
    };
    let mut record = match load_for(handle, ctx) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let caller = caller_str(ctx);
    let is_tee = matches!(resolve_caller(&record.policy, ctx), Some((_, CallerRole::Tee)));
    if let Err(e) = crate::carry_freeze::may_discard(record.carried_from.is_some(), record.audit_next_seq, record.created_at, now, is_tee) {
        let _ = audit_denial(ctx, &mut record, "DiscardCarry", &caller, AuditDecision::Denied, &e);
        return VaultResponse::Error(e);
    }
    match remove_record(&mut record, "DiscardCarry", &caller, "source changed during the carry", "discard", "", ctx) {
        Ok(()) => VaultResponse::KeyDeleted,
        Err(e) => e,
    }
}
