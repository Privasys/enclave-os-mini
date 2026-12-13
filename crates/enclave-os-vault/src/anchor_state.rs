// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The state of an anchor key and the rules that change it.
//!
//! An anchor is a small record, a version and a 32-byte hash, that one app's
//! enclave advances by compare-and-set. Every member of a vault group keeps
//! a whole copy; the client reads and writes a quorum. These rules are the
//! member's side: an advance moves exactly one step from the stored state,
//! a repeated advance with the same new hash is answered again, and a sync
//! never moves the stored state backwards.

/// Stored bytes: the version (8 bytes, big-endian) then the hash.
pub const ANCHOR_STATE_LEN: usize = 40;

/// An anchor's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorState {
    pub version: u64,
    pub hash: [u8; 32],
}

impl AnchorState {
    /// The state of a new anchor: version 0, a zero hash.
    pub const GENESIS: AnchorState = AnchorState { version: 0, hash: [0u8; 32] };

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(ANCHOR_STATE_LEN);
        v.extend_from_slice(&self.version.to_be_bytes());
        v.extend_from_slice(&self.hash);
        v
    }

    pub fn decode(bytes: &[u8]) -> Result<AnchorState, String> {
        if bytes.len() != ANCHOR_STATE_LEN {
            return Err(format!("an anchor holds {ANCHOR_STATE_LEN} bytes, not {}", bytes.len()));
        }
        let mut version = [0u8; 8];
        version.copy_from_slice(&bytes[..8]);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[8..]);
        Ok(AnchorState { version: u64::from_be_bytes(version), hash })
    }
}

/// What an advance does to the stored state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Advance {
    /// Stored was (from, prev): it becomes (from + 1, next).
    Advanced(AnchorState),
    /// Stored is already (from + 1, next): a retry, answered again.
    AlreadyThere(AnchorState),
    /// Anything else: refused, with the stored state.
    Mismatch(AnchorState),
}

/// Advance `stored` from (`from`, `prev`) to (`from` + 1, `next`).
pub fn advance(stored: AnchorState, from: u64, prev: &[u8; 32], next: &[u8; 32]) -> Advance {
    let Some(to) = from.checked_add(1) else {
        return Advance::Mismatch(stored);
    };
    if stored.version == from && &stored.hash == prev {
        return Advance::Advanced(AnchorState { version: to, hash: *next });
    }
    if stored.version == to && &stored.hash == next {
        return Advance::AlreadyThere(stored);
    }
    Advance::Mismatch(stored)
}

/// What a sync does to the stored state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sync {
    /// The offered state is newer, or the same: it is stored.
    Accepted(AnchorState),
    /// Same version, another hash: refused.
    Conflict(AnchorState),
    /// An older version: refused; the stored state never moves back.
    Stale(AnchorState),
}

/// Bring `stored` up to `offered`, never backwards.
pub fn sync(stored: AnchorState, offered: AnchorState) -> Sync {
    if offered.version > stored.version {
        Sync::Accepted(offered)
    } else if offered.version == stored.version {
        if offered.hash == stored.hash {
            Sync::Accepted(stored)
        } else {
            Sync::Conflict(stored)
        }
    } else {
        Sync::Stale(stored)
    }
}

use crate::types::{Condition, KeyPolicy, Mutability, Operation, OperationRule, PolicyField, PrincipalRef};

const ANCHOR_OPS: [Operation; 3] = [Operation::ReadAnchor, Operation::AdvanceAnchor, Operation::SyncAnchor];

/// The only rules an anchor may carry, checked at creation:
/// - exactly one TEE principal, and a rule granting it the three anchor
///   operations (and nothing else);
/// - at most a rule letting the owner promote a new measurement of that
///   enclave, behind a step-up;
/// - no other operation for anyone, not exportable;
/// - Operations, Mutability and Owner immutable, and no person may change
///   any field.
pub fn check_policy(policy: &KeyPolicy, exportable: bool) -> Result<(), String> {
    if exportable {
        return Err("an Anchor is never exportable".into());
    }
    if policy.principals.tees.len() != 1 {
        return Err("an Anchor names exactly one TEE principal".into());
    }
    let tee_only = |r: &OperationRule| {
        !r.principals.is_empty()
            && r.principals.iter().all(|p| matches!(p, PrincipalRef::Tee(0) | PrincipalRef::AnyTee))
    };
    let mut granted = false;
    for rule in &policy.operations {
        let anchor_ops = rule.ops.iter().all(|o| ANCHOR_OPS.contains(o));
        let promote_only = rule.ops.iter().all(|o| *o == Operation::PromoteProfile);
        if anchor_ops && tee_only(rule) {
            granted |= ANCHOR_OPS.iter().all(|o| rule.ops.contains(o));
        } else if promote_only
            && rule.principals.iter().all(|p| *p == PrincipalRef::Owner)
            && rule.requires.iter().any(|c| matches!(c, Condition::OidcStepUp { .. }))
        {
        } else {
            return Err("an Anchor's rules grant only the anchor operations to its enclave, and at most promote to its owner behind a step-up".into());
        }
    }
    if !granted {
        return Err("an Anchor's enclave must hold ReadAnchor, AdvanceAnchor and SyncAnchor".into());
    }
    let m: &Mutability = &policy.mutability;
    for f in [PolicyField::Operations, PolicyField::Mutability, PolicyField::Owner] {
        if !m.immutable.contains(&f) {
            return Err(format!("an Anchor's {f:?} must be immutable"));
        }
    }
    if !m.owner_can.is_empty() || !m.manager_can.is_empty() {
        return Err("no person may change an Anchor's policy fields".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(b: u8) -> [u8; 32] {
        [b; 32]
    }
    fn st(v: u64, b: u8) -> AnchorState {
        AnchorState { version: v, hash: h(b) }
    }


    fn policy(extra_rules: &str, immutable: &str, owner_can: &str) -> KeyPolicy {
        let j = format!(r#"{{"version":1,"principals":{{"owner":{{"Oidc":{{"issuer":"https://privasys.id","sub":"o","required_roles":[]}}}},"managers":[],"auditors":[],"tees":[{{"Tee":{{"name":"av","measurements":[{{"Mrenclave":"ab"}}],"attestation_servers":[],"required_oids":[]}}}}]}},"operations":[{{"ops":["ReadAnchor","AdvanceAnchor","SyncAnchor"],"principals":[{{"Tee":0}}],"requires":[]}}{extra_rules}],"lifecycle":{{"ttl_seconds":7776000,"auto_migrate_to_next_attestation_profile":false}},"mutability":{{"owner_can":[{owner_can}],"manager_can":[],"immutable":[{immutable}]}}}}"#);
        serde_json::from_str(&j).unwrap()
    }
    const IMM: &str = r#""Operations","Mutability","Owner""#;
    const PROMOTE: &str = r#",{"ops":["PromoteProfile"],"principals":["Owner"],"requires":[{"OidcStepUp":{"required_amr":["webauthn"],"operation_bound":true,"fresh_for_seconds":300,"binding":2}}]}"#;

    #[test]
    fn the_strict_anchor_policy_is_accepted_with_or_without_the_owner_promote() {
        check_policy(&policy("", IMM, ""), false).unwrap();
        check_policy(&policy(PROMOTE, IMM, ""), false).unwrap();
    }

    #[test]
    fn anything_wider_is_refused() {
        // Exportable.
        assert!(check_policy(&policy("", IMM, ""), true).is_err());
        // Another operation for the enclave, or any for the owner.
        assert!(check_policy(&policy(r#",{"ops":["ExportKey"],"principals":[{"Tee":0}],"requires":[]}"#, IMM, ""), false).is_err());
        assert!(check_policy(&policy(r#",{"ops":["AdvanceAnchor"],"principals":["Owner"],"requires":[]}"#, IMM, ""), false).is_err());
        // A promote without a step-up.
        assert!(check_policy(&policy(r#",{"ops":["PromoteProfile"],"principals":["Owner"],"requires":[]}"#, IMM, ""), false).is_err());
        // Operations, Mutability or Owner left changeable.
        assert!(check_policy(&policy("", r#""Mutability","Owner""#, ""), false).is_err());
        // A person allowed to change any field.
        assert!(check_policy(&policy("", IMM, r#""Tees""#), false).is_err());
    }

    #[test]
    fn encoding_round_trips_and_checks_length() {
        let s = st(7, 3);
        assert_eq!(AnchorState::decode(&s.encode()).unwrap(), s);
        assert!(AnchorState::decode(&[0u8; 39]).is_err());
        assert_eq!(AnchorState::decode(&AnchorState::GENESIS.encode()).unwrap(), AnchorState::GENESIS);
    }

    #[test]
    fn an_advance_moves_one_step_from_the_exact_state() {
        assert_eq!(advance(st(0, 0), 0, &h(0), &h(1)), Advance::Advanced(st(1, 1)));
        // Wrong version or wrong previous hash: refused, stored state returned.
        assert_eq!(advance(st(2, 5), 1, &h(5), &h(6)), Advance::Mismatch(st(2, 5)));
        assert_eq!(advance(st(2, 5), 2, &h(4), &h(6)), Advance::Mismatch(st(2, 5)));
    }

    #[test]
    fn a_retry_with_the_same_next_converges_and_another_next_is_refused() {
        assert_eq!(advance(st(3, 9), 2, &h(8), &h(9)), Advance::AlreadyThere(st(3, 9)));
        assert_eq!(advance(st(3, 9), 2, &h(8), &h(7)), Advance::Mismatch(st(3, 9)));
    }

    #[test]
    fn the_last_version_cannot_be_advanced() {
        let s = st(u64::MAX, 1);
        assert_eq!(advance(s, u64::MAX, &h(1), &h(2)), Advance::Mismatch(s));
    }

    #[test]
    fn a_sync_never_moves_back() {
        assert_eq!(sync(st(4, 1), st(6, 2)), Sync::Accepted(st(6, 2)));
        assert_eq!(sync(st(4, 1), st(4, 1)), Sync::Accepted(st(4, 1)));
        assert_eq!(sync(st(4, 1), st(4, 2)), Sync::Conflict(st(4, 1)));
        assert_eq!(sync(st(4, 1), st(3, 1)), Sync::Stale(st(4, 1)));
    }
}
