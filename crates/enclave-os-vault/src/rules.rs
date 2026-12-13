// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Changing a key's rules: UpdatePolicy, with the owner's bound approval, the mutability rules and the approval-by-default checks (wire formats §4, §5.3).

use super::*;

pub(crate) fn handle_update_policy(
    handle: &str,
    new_policy_raw: &serde_json::value::RawValue,
    binding: Option<BindingV2Request>,
    ctx: &RequestContext,
) -> VaultResponse {
    let mut record = match load_for(handle, ctx) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if expired(&record) {
        return VaultResponse::Error("key has expired".into());
    }
    let caller = caller_str(ctx);

    // The new policy is sent exactly as it will be stored (wire formats §5.1):
    // canonical, and in stored form, so the owner approves the JSON the vault
    // keeps and returns.
    let canonical = match v2::canonical_policy(new_policy_raw.get()) {
        Ok(c) => c,
        Err(e) => return VaultResponse::Error(e),
    };
    if let Err(e) = v2::check_sent_in_stored_form(new_policy_raw.get()) {
        return VaultResponse::Error(e);
    }
    let new_policy = canonical.policy;
    // A change that is not a narrowing waits while the key is carried; a
    // narrowing always applies (and ends the freeze by moving the version).
    if crate::narrow::narrows(&record.policy, &new_policy).is_err() {
        if let Err(e) = crate::anchor::refuse_widening(&record) {
            let _ = audit_denial(ctx, &mut record, "UpdatePolicy", &caller, AuditDecision::Denied, &e);
            return VaultResponse::Error(e);
        }
    }
    // update_policy_from (wire formats §5.3): the request names the policy it
    // replaces, which must be the one this vault holds now.
    let Some(replaced) = binding.as_ref().and_then(|b| b.replaced_pd.clone()) else {
        return VaultResponse::Error(
            "an update names the policy it replaces (binding.replaced_pd, update_policy_from)".into(),
        );
    };
    let current = match v2::stored_policy_digest(&record.policy) {
        Ok(pd) => pd,
        Err(e) => return VaultResponse::Error(e),
    };
    if replaced != current {
        let e = "replaced_pd is not this key's current policy: the policy changed since the approval was asked for".to_string();
        let _ = audit_denial(ctx, &mut record, "UpdatePolicy", &caller, AuditDecision::Denied, &e);
        return VaultResponse::Error(e);
    }
    let enrolments = binding.as_ref().map(|b| b.enrolments.clone()).unwrap_or_default();
    let (op, target) = ("update_policy_from", Ok(v2::update_from_target(&current, &canonical.pd)));
    let op_binding = crate::policy::OpBinding {
        policy_version: record.policy_version,
        v2: Some(crate::policy::OpBindingV2::from_request(op, target, binding)),
    };

    // The change itself is checked first, so a change the vault refuses never
    // spends the single-use approval that came with it.
    let role = match resolve_caller(&record.policy, ctx) {
        Some((_pref, role)) => role,
        None => return VaultResponse::Error("caller is not in policy.principals".into()),
    };
    if let Err(e) = v2::check_no_approval_downgrade(&record.policy, &new_policy, record.exportable)
    {
        let _ = audit_denial(ctx, &mut record, "UpdatePolicy", &caller, AuditDecision::Denied, &e);
        return VaultResponse::Error(e);
    }
    if let Err(e) = evaluate_policy_update(&record.policy, &new_policy, role) {
        let _ = audit_denial(ctx,
            &mut record,
            "UpdatePolicy",
            &caller,
            AuditDecision::Denied,
            &e,
        );
        return VaultResponse::Error(e);
    }
    // A credential pinned by this change proves it is held, and is vouched for
    // when it names a provider (wire formats §15.5).
    let checked = match now_secs() {
        Some(now) => crate::approvals::check_enrolments(
            Some(&record.policy),
            &new_policy,
            handle,
            &canonical.pd,
            &enrolments,
            now,
        ),
        None => Err(NO_TRUSTED_TIME.to_string()),
    };
    if let Err(e) = checked {
        let _ = audit_denial(ctx, &mut record, "UpdatePolicy", &caller, AuditDecision::Denied, &e);
        return VaultResponse::Error(e);
    }
    if let Err(e) = evaluate_op(
        &record.policy,
        Operation::UpdatePolicy,
        handle,
        ctx,
        Some(&op_binding),
    ) {
        let _ = audit_denial(ctx,
            &mut record,
            "UpdatePolicy",
            &caller,
            AuditDecision::Denied,
            &e,
        );
        return VaultResponse::Error(e);
    }

    // A strict tightening (wire formats §4.1) is audited as its own decision.
    let (what, detail) = match v2::tightening_rules(&record.policy, &new_policy) {
        Ok(rules) if !rules.is_empty() => (
            "TightenApprovals",
            format!("bound step-up added to rules {rules:?}"),
        ),
        // A holder addition (wire formats §13.8), likewise.
        _ => match v2::approver_addition(&record.policy, &new_policy) {
            Ok(rules) => (
                "AddApprovers",
                format!(
                    "approvers added: {} managers -> {}; Approvals added to rules {rules:?}",
                    record.policy.principals.managers.len(),
                    new_policy.principals.managers.len()
                ),
            ),
            Err(_) => match v2::approver_removal(&record.policy, &new_policy) {
                Ok(rules) => (
                    "RemoveApprovers",
                    format!(
                        "approvers removed: {} managers -> {}; Approvals removed from rules {rules:?}",
                        record.policy.principals.managers.len(),
                        new_policy.principals.managers.len()
                    ),
                ),
                Err(_) => ("UpdatePolicy", String::new()),
            },
        },
    };
    record.policy = new_policy;
    record.policy_version = record.policy_version.saturating_add(1);
    // Governed by its owner now: a pending threshold key can no longer be
    // aborted.
    record.pending_creation = None;

    if let Err(e) = audit_and_save(
        &mut record,
        what,
        &caller,
        AuditDecision::Allowed,
        &detail,
    ) {
        return e;
    }
    VaultResponse::PolicyUpdated {
        policy_version: record.policy_version,
    }
}
