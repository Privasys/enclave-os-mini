// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Which policy fields an `UpdatePolicy` changes, and whether the key's
//! `mutability` lets a person change them. Pure functions of the policy types,
//! so the host tests (tests/vault-narrow-unit) compile this file unchanged.

use std::string::String;
use std::vec::Vec;

use crate::types::{KeyPolicy, Mutability, PolicyField};

/// The policy fields that differ between `old` and `new`.
pub fn diff_policy_fields(old: &KeyPolicy, new: &KeyPolicy) -> Vec<PolicyField> {
    use PolicyField as F;
    let mut out = Vec::new();
    if old.principals.owner != new.principals.owner {
        out.push(F::Owner);
    }
    if old.principals.managers != new.principals.managers {
        out.push(F::Managers);
    }
    if old.principals.auditors != new.principals.auditors {
        out.push(F::Auditors);
    }
    if old.principals.tees != new.principals.tees {
        out.push(F::Tees);
    }
    // `approval` decides whether the operation rules must ask for approvals,
    // so changing it is a change to the operation rules.
    if old.operations != new.operations || old.approval != new.approval {
        out.push(F::Operations);
    }
    if old.lifecycle != new.lifecycle {
        out.push(F::Lifecycle);
    }
    if old.mutability != new.mutability {
        out.push(F::Mutability);
    }
    // Providers decide who every provider principal is (wire formats §15.2).
    // Appending one changes no existing principal's meaning: it counts as a
    // change of the managers, whose slots are where new people go. Any other
    // change (an entry edited, removed or reordered) can change who the owner
    // is, so it counts as a change of the owner, frozen by default.
    if old.providers != new.providers {
        let appended = new.providers.len() > old.providers.len()
            && new.providers[..old.providers.len()] == old.providers[..];
        let f = if appended { F::Managers } else { F::Owner };
        if !out.contains(&f) {
            out.push(f);
        }
    }
    out
}

/// Whether a person may change `changed` under the key's mutability `m`:
/// every field must be in that person's list (`owner_can` for the owner,
/// `manager_can` for a manager) and none may be immutable. `role` names the
/// caller in the error, as `UpdatePolicy` reports it.
pub fn person_may_change(
    m: &Mutability,
    owner: bool,
    role: &str,
    changed: &[PolicyField],
) -> Result<(), String> {
    let allowed = if owner { &m.owner_can } else { &m.manager_can };
    for field in changed {
        if m.immutable.contains(field) {
            return Err(format!("policy field {:?} is immutable", field));
        }
        if !allowed.contains(field) {
            return Err(format!(
                "caller role {} is not allowed to change policy field {:?}",
                role, field
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Operation, OperationRule, PrincipalRef};

    /// A key policy as a client may send it: no `mutability` at all.
    const WITHOUT_MUTABILITY: &str = r#"{"version":1,"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"o","required_roles":[]}},"managers":[{"Oidc":{"issuer":"https://privasys.id","sub":"m","required_roles":[]}}],"auditors":[],"tees":[{"Tee":{"name":"app","measurements":[{"Mrenclave":"ab"}],"attestation_servers":[],"required_oids":[]}}]},"operations":[{"ops":["Mac","ExportKey"],"principals":["AnyTee"],"requires":[]}],"lifecycle":{"ttl_seconds":7776000,"auto_migrate_to_next_attestation_profile":false}}"#;

    fn without_mutability() -> KeyPolicy {
        serde_json::from_str(WITHOUT_MUTABILITY).unwrap()
    }

    fn with_owner_rule(p: &KeyPolicy, op: Operation) -> KeyPolicy {
        let mut n = p.clone();
        n.operations.push(OperationRule {
            ops: vec![op],
            principals: vec![PrincipalRef::Owner],
            requires: Vec::new(),
        });
        n
    }

    fn changes(old: &KeyPolicy, new: &KeyPolicy, owner: bool) -> Result<(), String> {
        let role = if owner { "Owner" } else { "Manager" };
        person_may_change(&old.mutability, owner, role, &diff_policy_fields(old, new))
    }

    #[test]
    fn the_default_keeps_the_operation_rules_fixed() {
        let m = Mutability::default();
        for f in [
            PolicyField::Operations,
            PolicyField::Mutability,
            PolicyField::Owner,
        ] {
            assert!(!m.owner_can.contains(&f), "owner_can holds {f:?}");
            assert!(!m.manager_can.contains(&f), "manager_can holds {f:?}");
        }
        assert!(m.immutable.contains(&PolicyField::Owner));
        assert!(m.immutable.contains(&PolicyField::Mutability));
        // Operations is not frozen: the owner's narrowing paths (§13.8, §4.1)
        // stay open.
        assert!(!m.immutable.contains(&PolicyField::Operations));
    }

    #[test]
    fn an_omitted_mutability_takes_the_default() {
        assert_eq!(without_mutability().mutability, Mutability::default());
    }

    #[test]
    fn an_omitted_mutability_refuses_a_new_mac_or_export_rule() {
        let old = without_mutability();
        for op in [Operation::Mac, Operation::ExportKey, Operation::Unwrap] {
            let new = with_owner_rule(&old, op);
            assert_eq!(
                diff_policy_fields(&old, &new),
                vec![PolicyField::Operations]
            );
            for owner in [true, false] {
                assert!(changes(&old, &new, owner).is_err(), "{op:?}, owner {owner}");
            }
        }
        // Handing an existing rule to a person widens it too.
        let mut new = old.clone();
        new.operations[0].principals.push(PrincipalRef::Manager(0));
        assert!(changes(&old, &new, true).is_err());
    }

    #[test]
    fn an_omitted_mutability_refuses_a_change_to_mutability() {
        let old = without_mutability();
        let mut new = old.clone();
        new.mutability.owner_can.push(PolicyField::Operations);
        assert_eq!(
            diff_policy_fields(&old, &new),
            vec![PolicyField::Mutability]
        );
        assert_eq!(
            changes(&old, &new, true).unwrap_err(),
            "policy field Mutability is immutable"
        );
        assert!(changes(&old, &new, false).is_err());
    }

    #[test]
    fn the_owner_still_changes_what_the_default_lists() {
        let old = without_mutability();
        let mut new = old.clone();
        new.lifecycle.ttl_seconds = 86400;
        assert!(changes(&old, &new, true).is_ok());
        assert!(changes(&old, &new, false).is_err());
    }

    #[test]
    fn an_explicit_mutability_behaves_as_before() {
        // A key that hands the owner its operation rules keeps that power.
        let explicit = WITHOUT_MUTABILITY.replacen(
            r#","lifecycle""#,
            r#","mutability":{"owner_can":["Operations","Tees"],"manager_can":[],"immutable":["Owner"]},"lifecycle""#,
            1,
        );
        let old: KeyPolicy = serde_json::from_str(&explicit).unwrap();
        assert_eq!(
            old.mutability.owner_can,
            vec![PolicyField::Operations, PolicyField::Tees]
        );
        assert_eq!(old.mutability.immutable, vec![PolicyField::Owner]);
        let new = with_owner_rule(&old, Operation::Mac);
        assert!(changes(&old, &new, true).is_ok());
        assert!(changes(&old, &new, false).is_err());
        // An app key as the control plane writes it: the rules stay fixed.
        let app = WITHOUT_MUTABILITY.replacen(
            r#","lifecycle""#,
            r#","mutability":{"owner_can":["Tees","PendingProfiles","Lifecycle"],"manager_can":["PendingProfiles"],"immutable":["Owner"]},"lifecycle""#,
            1,
        );
        let old: KeyPolicy = serde_json::from_str(&app).unwrap();
        assert!(changes(&old, &with_owner_rule(&old, Operation::ExportKey), true).is_err());
    }

    #[test]
    fn a_stored_policy_keeps_its_mutability_explicit() {
        // Records store the parsed policy, so the default is written out and a
        // later change of the default does not reach a stored key.
        let stored = serde_json::to_value(without_mutability()).unwrap();
        let m = &stored["mutability"];
        assert_eq!(
            m["owner_can"],
            serde_json::json!([
                "Managers",
                "Auditors",
                "Tees",
                "Lifecycle",
                "PendingProfiles"
            ])
        );
        assert_eq!(m["immutable"], serde_json::json!(["Owner", "Mutability"]));
    }
}
