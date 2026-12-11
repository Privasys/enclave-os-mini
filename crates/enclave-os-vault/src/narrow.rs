// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! A narrowed carry: a key moved to this vault (renewal onto another group, or
//! rotation) may take a NARROWER policy than the one carried from its source,
//! never a wider one.
//!
//! The carried policy is the source key's, read by the running enclave from
//! the source vaults and sent verbatim. With `narrow`, the new key takes the
//! grant's policy instead, and only when [`narrows`] proves that the grant's
//! policy allows nothing the carried one did not. Whoever mints grants can then
//! take access away at a renewal (for example a person's export rule), and can
//! never add any.
//!
//! Every field of the policy has its rule here, and the destructuring below is
//! exhaustive: a field added to [`KeyPolicy`] or its parts does not compile
//! until its rule is written, so a new field fails closed.
//!
//! Membership is exact equality of values, never a semantic subset: a TEE
//! profile with fewer measurements or required OIDs is WIDER, so it is not
//! "in" the old set. Rule principals are compared by the values they resolve
//! to, never by index, so reordering a set cannot remap a rule.

use crate::types::{
    Condition, KeyPolicy, Lifecycle, Mutability, OperationRule, Principal, PrincipalRef,
    PrincipalSet,
};

/// The capability a build publishes when it accepts a narrowed carry.
pub const CAPABILITY_CARRY_NARROW: &str = "carry-narrow-v1";

/// What a narrowed carry changed, for the audit log.
#[derive(Debug, PartialEq, Eq)]
pub struct Narrowing {
    pub old_rules: usize,
    pub new_rules: usize,
    /// Old rules no new rule is identical to (removed or narrowed).
    pub changed_old_rules: Vec<usize>,
}

/// Whether `new` allows nothing `old` did not. Errors name the first field
/// that would widen.
pub fn narrows(old: &KeyPolicy, new: &KeyPolicy) -> Result<Narrowing, String> {
    let KeyPolicy {
        version: old_version,
        principals: old_principals,
        operations: old_operations,
        mutability: old_mutability,
        lifecycle: old_lifecycle,
        approval: old_approval,
        providers: old_providers,
    } = old;
    let KeyPolicy {
        version: new_version,
        principals: new_principals,
        operations: new_operations,
        mutability: new_mutability,
        lifecycle: new_lifecycle,
        approval: new_approval,
        providers: new_providers,
    } = new;

    // The policy format: equal.
    if old_version != new_version {
        return Err("narrow: the policy version differs".into());
    }
    // Providers: equal. Principals point into them by index.
    if old_providers != new_providers {
        return Err("narrow: the providers differ".into());
    }
    // Approval mode: equal.
    if old_approval != new_approval {
        return Err("narrow: the approval mode differs".into());
    }
    principals_narrow(old_principals, new_principals)?;
    mutability_narrows(old_mutability, new_mutability)?;
    lifecycle_equal(old_lifecycle, new_lifecycle)?;

    for (i, rule) in new_operations.iter().enumerate() {
        let covered = old_operations
            .iter()
            .any(|o| rule_covered(o, old_principals, rule, new_principals));
        if !covered {
            return Err(format!("narrow: rule {i} allows something no old rule did"));
        }
    }
    let changed_old_rules = old_operations
        .iter()
        .enumerate()
        .filter(|(_, o)| {
            !new_operations
                .iter()
                .any(|n| same_rule(o, old_principals, n, new_principals))
        })
        .map(|(i, _)| i)
        .collect();
    Ok(Narrowing {
        old_rules: old_operations.len(),
        new_rules: new_operations.len(),
        changed_old_rules,
    })
}

fn principals_narrow(old: &PrincipalSet, new: &PrincipalSet) -> Result<(), String> {
    let PrincipalSet { owner: old_owner, managers: old_managers, auditors: old_auditors, tees: old_tees } = old;
    let PrincipalSet { owner: new_owner, managers: new_managers, auditors: new_auditors, tees: new_tees } = new;
    if old_owner != new_owner {
        return Err("narrow: the owner differs".into());
    }
    for (name, olds, news) in [
        ("manager", old_managers, new_managers),
        ("auditor", old_auditors, new_auditors),
        ("TEE", old_tees, new_tees),
    ] {
        if let Some(p) = news.iter().position(|n| !olds.contains(n)) {
            return Err(format!("narrow: {name} {p} is not one of the old {name}s, exactly"));
        }
    }
    Ok(())
}

fn mutability_narrows(old: &Mutability, new: &Mutability) -> Result<(), String> {
    let Mutability { owner_can: old_owner_can, manager_can: old_manager_can, immutable: old_immutable } = old;
    let Mutability { owner_can: new_owner_can, manager_can: new_manager_can, immutable: new_immutable } = new;
    if new_owner_can.iter().any(|f| !old_owner_can.contains(f)) {
        return Err("narrow: the owner may change a field it could not".into());
    }
    if new_manager_can.iter().any(|f| !old_manager_can.contains(f)) {
        return Err("narrow: a manager may change a field it could not".into());
    }
    if old_immutable.iter().any(|f| !new_immutable.contains(f)) {
        return Err("narrow: a field that was immutable no longer is".into());
    }
    Ok(())
}

fn lifecycle_equal(old: &Lifecycle, new: &Lifecycle) -> Result<(), String> {
    let Lifecycle { ttl_seconds: old_ttl, auto_migrate_to_next_attestation_profile: old_auto } = old;
    let Lifecycle { ttl_seconds: new_ttl, auto_migrate_to_next_attestation_profile: new_auto } = new;
    if old_ttl != new_ttl || old_auto != new_auto {
        return Err("narrow: the lifecycle differs".into());
    }
    Ok(())
}

/// A rule principal, resolved to what it names.
#[derive(PartialEq)]
enum Named<'a> {
    Owner(&'a Principal),
    Manager(&'a Principal),
    Auditor(&'a Principal),
    Tee(&'a Principal),
    AnyTee,
    /// An index with nothing behind it: never matches.
    Dangling,
}

fn resolve<'a>(r: &PrincipalRef, set: &'a PrincipalSet) -> Named<'a> {
    let at = |v: &'a Vec<Principal>, i: &u32| v.get(*i as usize);
    match r {
        PrincipalRef::Owner => Named::Owner(&set.owner),
        PrincipalRef::Manager(i) => at(&set.managers, i).map_or(Named::Dangling, Named::Manager),
        PrincipalRef::Auditor(i) => at(&set.auditors, i).map_or(Named::Dangling, Named::Auditor),
        PrincipalRef::Tee(i) => at(&set.tees, i).map_or(Named::Dangling, Named::Tee),
        PrincipalRef::AnyTee => Named::AnyTee,
    }
}

/// Whether old rule `o` allows everything new rule `n` does.
fn rule_covered(o: &OperationRule, op: &PrincipalSet, n: &OperationRule, np: &PrincipalSet) -> bool {
    let OperationRule { ops: o_ops, principals: o_refs, requires: o_requires } = o;
    let OperationRule { ops: n_ops, principals: n_refs, requires: n_requires } = n;
    if n_ops.iter().any(|x| !o_ops.contains(x)) {
        return false;
    }
    let old_named: Vec<Named> = o_refs.iter().map(|r| resolve(r, op)).collect();
    for r in n_refs {
        let named = resolve(r, np);
        let ok = match &named {
            Named::Dangling => false,
            // A specific TEE is covered by the same TEE, or by AnyTee over a
            // set that holds it (principals_narrow keeps the new TEEs among
            // the old ones, exactly).
            Named::Tee(t) => old_named.contains(&named)
                || (old_named.contains(&Named::AnyTee) && op.tees.contains(t)),
            _ => old_named.contains(&named),
        };
        if !ok {
            return false;
        }
    }
    // Conditions kept or added: every old condition is met by a new one.
    o_requires
        .iter()
        .all(|oc| n_requires.iter().any(|nc| condition_covers(oc, op, nc, np)))
}

/// Whether new condition `nc` demands at least what old condition `oc` did,
/// as the evaluator (policy.rs) enforces it.
fn condition_covers(oc: &Condition, op: &PrincipalSet, nc: &Condition, np: &PrincipalSet) -> bool {
    match (oc, nc) {
        (
            Condition::OidcStepUp { required_amr: o_amr, operation_bound: _, fresh_for_seconds: o_fresh, binding: o_binding },
            Condition::OidcStepUp { required_amr: n_amr, operation_bound: _, fresh_for_seconds: n_fresh, binding: n_binding },
        ) => {
            // The evaluator never reads `operation_bound`, and enforces
            // binding 0 (keys written before v2) exactly as binding 2: both
            // are bound by binding v2. Any other value is refused there, so
            // it is refused here too.
            let known = |b: &u8| *b == 0 || *b == 2;
            known(o_binding)
                && known(n_binding)
                && o_amr.iter().all(|m| n_amr.contains(m))
                // 0 means no freshness check at all, the loosest.
                && (*o_fresh == 0 || (*n_fresh != 0 && n_fresh <= o_fresh))
        }
        (
            Condition::Approvals { from: o_from, min_distinct: o_min, distinct_from_proposer: o_dfp },
            Condition::Approvals { from: n_from, min_distinct: n_min, distinct_from_proposer: n_dfp },
        ) => {
            let o_named: Vec<Named> = o_from.iter().map(|r| resolve(r, op)).collect();
            let n_named: Vec<Named> = n_from.iter().map(|r| resolve(r, np)).collect();
            // The same approvers, by value, and at least as many of them.
            o_named.len() == n_named.len()
                && o_named.iter().all(|x| *x != Named::Dangling && n_named.contains(x))
                && n_min >= o_min
                && o_dfp == n_dfp
        }
        _ => false,
    }
}

/// Identical rules, by value.
fn same_rule(o: &OperationRule, op: &PrincipalSet, n: &OperationRule, np: &PrincipalSet) -> bool {
    o.ops == n.ops
        && o.requires.len() == n.requires.len()
        && o.principals.len() == n.principals.len()
        && o.principals.iter().zip(&n.principals).all(|(a, b)| resolve(a, op) == resolve(b, np))
        && rule_covered(o, op, n, np)
        && rule_covered(n, np, o, op)
}

/// A key handle's stem and generation: ".../v<n>" or ".../gen-<n>".
pub fn generation(handle: &str) -> Option<(&str, &str, u64)> {
    let (stem, last) = handle.rsplit_once('/')?;
    for prefix in ["gen-", "v"] {
        if let Some(digits) = last.strip_prefix(prefix) {
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return Some((stem, prefix, digits.parse().ok()?));
            }
        }
    }
    None
}

/// The most generations a narrowed carry may step over (tombstones on the
/// target, as the control plane's re-home steps over them).
pub const MAX_GENERATION_STEP: u64 = 9;

/// A narrowed carry keeps the key's name: the same stem and form, a later
/// generation, at most [`MAX_GENERATION_STEP`] on.
pub fn check_generation_step(predecessor: &str, handle: &str) -> Result<(), String> {
    let (ps, pp, pn) = generation(predecessor)
        .ok_or_else(|| "narrow: the predecessor has no generation".to_string())?;
    let (hs, hp, hn) =
        generation(handle).ok_or_else(|| "narrow: the handle has no generation".to_string())?;
    if ps != hs || pp != hp {
        return Err("narrow: the handle is not the predecessor's name".into());
    }
    if hn <= pn || hn > pn + MAX_GENERATION_STEP {
        return Err("narrow: the handle is not a next generation of the predecessor".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        AttestationProfile, AttestationServer, Measurement, Operation, OidRequirement, PolicyField,
    };

    fn profile(mrenclave: &str) -> AttestationProfile {
        AttestationProfile {
            name: format!("app:x / SGX ({mrenclave})"),
            measurements: vec![Measurement::Mrenclave(mrenclave.into())],
            attestation_servers: vec![AttestationServer {
                url: "https://as.privasys.org/verify".into(),
                pinned_spki_sha256_hex: None,
            }],
            required_oids: vec![
                OidRequirement { oid: "1.3.6.1.4.1.65230.4.2".into(), value: "code".into() },
                OidRequirement { oid: "1.3.6.1.4.1.65230.4.1".into(), value: "app".into() },
            ],
            acceptable_tcb_statuses: None,
            allowed_platform_ids: Vec::new(),
        }
    }

    fn oidc(sub: &str, roles: &[&str]) -> Principal {
        Principal::Oidc {
            issuer: "https://privasys.id".into(),
            sub: sub.into(),
            required_roles: roles.iter().map(|r| r.to_string()).collect(),
            provider: None,
        }
    }

    fn step_up(binding: u8, bound: bool) -> Condition {
        Condition::OidcStepUp {
            required_amr: vec!["webauthn".into()],
            operation_bound: bound,
            fresh_for_seconds: 300,
            binding,
        }
    }

    fn rule(ops: &[Operation], refs: &[PrincipalRef], requires: Vec<Condition>) -> OperationRule {
        OperationRule { ops: ops.to_vec(), principals: refs.to_vec(), requires }
    }

    /// An app key as the control plane writes it today: rule 3 lets the owner
    /// export; rule 2 is a binding-v1 step-up, as keys written before v2 have.
    fn app_key() -> KeyPolicy {
        use Operation::*;
        use PrincipalRef as R;
        KeyPolicy {
            version: 1,
            principals: PrincipalSet {
                owner: oidc("owner", &[]),
                managers: vec![oidc("", &["approver"])],
                auditors: vec![],
                tees: vec![Principal::Tee(profile("aaaa")), Principal::Tee(profile("bbbb"))],
            },
            operations: vec![
                rule(&[ExportKey], &[R::AnyTee], vec![]),
                rule(&[PromoteProfile], &[R::Owner, R::Manager(0)], vec![step_up(2, true)]),
                rule(&[UpdatePolicy, DeleteKey], &[R::Owner, R::Manager(0)], vec![step_up(0, false)]),
                rule(&[ExportKey], &[R::Owner], vec![step_up(2, true)]),
            ],
            mutability: Mutability {
                owner_can: vec![PolicyField::Tees, PolicyField::PendingProfiles, PolicyField::Lifecycle],
                manager_can: vec![PolicyField::PendingProfiles],
                immutable: vec![PolicyField::Owner],
            },
            lifecycle: Lifecycle { ttl_seconds: 0, auto_migrate_to_next_attestation_profile: false },
            approval: None,
            providers: Vec::new(),
        }
    }

    fn without_owner_export() -> KeyPolicy {
        let mut p = app_key();
        p.operations.remove(3);
        p
    }

    #[test]
    fn dropping_the_owners_export_narrows_and_is_recorded() {
        let n = narrows(&app_key(), &without_owner_export()).unwrap();
        assert_eq!(n, Narrowing { old_rules: 4, new_rules: 3, changed_old_rules: vec![3] });
        // Identical policies narrow too, with nothing changed.
        assert!(narrows(&app_key(), &app_key()).unwrap().changed_old_rules.is_empty());
    }

    #[test]
    fn freezing_the_rules_narrows() {
        let mut p = without_owner_export();
        p.mutability.immutable.push(PolicyField::Operations);
        assert!(narrows(&app_key(), &p).is_ok());
    }

    #[test]
    fn a_new_op_is_refused() {
        let mut p = app_key();
        p.operations[0].ops.push(Operation::DeleteKey);
        assert!(narrows(&app_key(), &p).is_err());
    }

    #[test]
    fn a_new_principal_is_refused() {
        let mut p = app_key();
        p.principals.managers.push(oidc("mallory", &[]));
        assert!(narrows(&app_key(), &p).is_err());
        // Or the same principals, with a rule given to one that lacked it.
        let mut p = app_key();
        p.operations[3].principals.push(PrincipalRef::Manager(0));
        assert!(narrows(&app_key(), &p).is_err());
    }

    #[test]
    fn a_dropped_condition_is_refused() {
        let mut p = app_key();
        p.operations[3].requires.clear();
        assert!(narrows(&app_key(), &p).is_err());
        // A looser step-up is a dropped condition too.
        let mut p = app_key();
        p.operations[3].requires = vec![Condition::OidcStepUp {
            required_amr: vec!["webauthn".into()],
            operation_bound: true,
            fresh_for_seconds: 600,
            binding: 2,
        }];
        assert!(narrows(&app_key(), &p).is_err());
    }

    #[test]
    fn widened_mutability_is_refused() {
        let mut p = app_key();
        p.mutability.owner_can.push(PolicyField::Operations);
        assert!(narrows(&app_key(), &p).is_err());
        let mut p = app_key();
        p.mutability.manager_can.push(PolicyField::Tees);
        assert!(narrows(&app_key(), &p).is_err());
        let mut p = app_key();
        p.mutability.immutable.clear();
        assert!(narrows(&app_key(), &p).is_err());
    }

    #[test]
    fn another_owner_lifecycle_or_approval_is_refused() {
        let mut p = app_key();
        p.principals.owner = oidc("mallory", &[]);
        assert!(narrows(&app_key(), &p).is_err());
        let mut p = app_key();
        p.lifecycle.auto_migrate_to_next_attestation_profile = true;
        assert!(narrows(&app_key(), &p).is_err());
        let mut p = app_key();
        p.approval = Some("none".into());
        assert!(narrows(&app_key(), &p).is_err());
    }

    #[test]
    fn reordered_principals_are_compared_by_value() {
        let mut old = app_key();
        old.principals.managers = vec![oidc("", &["approver"]), oidc("", &["auditor-ish"])];
        // Swapping the managers while keeping the indices remaps the rules:
        // refused.
        let mut p = old.clone();
        p.principals.managers.swap(0, 1);
        assert!(narrows(&old, &p).is_err());
        // Swapping them and the indices with them names the same people: fine.
        let mut p = old.clone();
        p.principals.managers.swap(0, 1);
        for r in &mut p.operations {
            for x in &mut r.principals {
                if *x == PrincipalRef::Manager(0) {
                    *x = PrincipalRef::Manager(1);
                }
            }
        }
        assert!(narrows(&old, &p).is_ok());
    }

    #[test]
    fn a_tee_profile_with_a_dropped_required_oid_is_wider_and_refused() {
        let mut p = app_key();
        let mut wider = profile("aaaa");
        wider.required_oids.pop();
        p.principals.tees[0] = Principal::Tee(wider);
        assert!(narrows(&app_key(), &p).is_err());
        // So is one with an extra measurement.
        let mut p = app_key();
        let mut wider = profile("aaaa");
        wider.measurements.push(Measurement::Mrenclave("cccc".into()));
        p.principals.tees[0] = Principal::Tee(wider);
        assert!(narrows(&app_key(), &p).is_err());
    }

    #[test]
    fn a_binding_v1_key_narrows_onto_the_v2_template() {
        // Rule 2 is stored as binding 0 / operation_bound false (before v2);
        // the template writes binding 2 / bound. The evaluator enforces both
        // as binding v2, so this is not a widening.
        let mut p = without_owner_export();
        p.operations[2].requires = vec![step_up(2, true)];
        assert!(narrows(&app_key(), &p).is_ok());
        // An unknown binding version stays refused.
        let mut p = without_owner_export();
        p.operations[2].requires = vec![step_up(3, true)];
        assert!(narrows(&app_key(), &p).is_err());
    }

    #[test]
    fn a_renewal_across_a_measurement_change_narrows() {
        // The new runtime (bbbb) was staged and promoted on the old key before
        // the roll, so the old key holds both; the new one keeps only bbbb.
        let mut p = without_owner_export();
        p.principals.tees.remove(0);
        assert!(narrows(&app_key(), &p).is_ok());
        // A measurement the old key never accepted: refused.
        let mut p = without_owner_export();
        p.principals.tees.push(Principal::Tee(profile("cccc")));
        assert!(narrows(&app_key(), &p).is_err());
    }

    #[test]
    fn unknown_wire_fields_carry_nothing() {
        // KeyPolicy has no catch-all: a field this build does not know is
        // dropped when the policy is parsed, before narrows() or the store see
        // it, so it can grant nothing. A field added to the struct later does
        // not compile until narrows() gives it a rule (exhaustive destructuring).
        let mut v = serde_json::to_value(app_key()).unwrap();
        v.as_object_mut().unwrap().insert("export_to_everyone".into(), serde_json::json!(true));
        let parsed: KeyPolicy = serde_json::from_value(v).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), serde_json::to_value(app_key()).unwrap());
    }

    #[test]
    fn a_narrowed_carry_keeps_the_name() {
        assert!(check_generation_step("apps.privasys.org/x/storage-kek/v7", "apps.privasys.org/x/storage-kek/v8").is_ok());
        assert!(check_generation_step("apps.privasys.org/x/storage-kek/v7", "apps.privasys.org/x/storage-kek/v16").is_ok());
        assert!(check_generation_step("apps.privasys.org/x/storage-kek/v7", "apps.privasys.org/x/storage-kek/v17").is_err());
        assert!(check_generation_step("apps.privasys.org/x/storage-kek/v7", "apps.privasys.org/x/storage-kek/v7").is_err());
        assert!(check_generation_step("apps.privasys.org/x/storage-kek/v7", "apps.privasys.org/y/storage-kek/v8").is_err());
        assert!(check_generation_step("apps.privasys.org/x/data/gen-3", "apps.privasys.org/x/data/v4").is_err());
        assert!(check_generation_step("apps.privasys.org/x/data/gen-3", "apps.privasys.org/x/data/gen-4").is_ok());
    }
}
