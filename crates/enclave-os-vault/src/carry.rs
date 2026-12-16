// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! A key carried to another group: the freeze its enclave asks for while it
//! carries the key (carry_freeze.rs holds the rules), and the discard of a
//! carried copy that is still unused.

use super::*;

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
