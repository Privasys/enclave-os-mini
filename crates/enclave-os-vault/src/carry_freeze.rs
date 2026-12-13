// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Freezing a key's policy against widening while it is carried to another
//! group.
//!
//! A carry reads the key on its old group and creates it on the new one. An
//! owner change landing in between would be lost. A freeze, asked by the
//! carrying enclave for a given policy version, refuses widening changes
//! (promotes, stages) until it ends. Narrowing changes (retire, revoke,
//! tightening, delete) are never refused: they apply and move the policy
//! version, which ends the freeze, and the carrier's re-read after its write
//! sees the change and redoes the carry from the narrower policy. Freezes are
//! bounded so no enclave can hold a key frozen.

use serde::{Deserialize, Serialize};

/// Longest freeze.
pub const MAX_FREEZE_SECONDS: u64 = 600;
/// Most freezes started per key in one hour.
pub const MAX_FREEZES_PER_HOUR: usize = 3;

/// A freeze in force while `until` is in the future and the key's policy
/// version is still `policy_version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarryFreeze {
    pub policy_version: u32,
    pub until: u64,
}

/// Whether `freeze` holds now on a key at `policy_version`.
pub fn in_force(freeze: Option<CarryFreeze>, policy_version: u32, now: u64) -> bool {
    matches!(freeze, Some(f) if now < f.until && f.policy_version == policy_version)
}

/// Start a freeze of `seconds` at `given_version` on a key at
/// `policy_version` whose earlier freezes started at `started`. Returns the
/// freeze and the start times to keep (the last hour's, plus this one).
pub fn start(
    current: Option<CarryFreeze>,
    policy_version: u32,
    started: &[u64],
    now: u64,
    given_version: u32,
    seconds: u64,
) -> Result<(CarryFreeze, Vec<u64>), String> {
    if seconds == 0 || seconds > MAX_FREEZE_SECONDS {
        return Err(format!("a freeze lasts 1..={MAX_FREEZE_SECONDS} seconds"));
    }
    if given_version != policy_version {
        return Err("the key's policy changed since it was read; read it again".into());
    }
    if in_force(current, policy_version, now) {
        return Err("the key is already frozen for a move".into());
    }
    let mut recent: Vec<u64> = started.iter().copied().filter(|t| now < t.saturating_add(3600)).collect();
    if recent.len() >= MAX_FREEZES_PER_HOUR {
        return Err(format!("at most {MAX_FREEZES_PER_HOUR} freezes per hour on one key"));
    }
    recent.push(now);
    Ok((CarryFreeze { policy_version, until: now.saturating_add(seconds) }, recent))
}

/// How long after its creation a carried key can still be discarded.
pub const DISCARD_WINDOW_SECONDS: u64 = 900;

/// Whether a carried create can be discarded by the enclave that made it, after
/// its source changed during the carry: a carried create, still unused (its
/// audit holds only the create), at most 15 minutes old, asked by one of the
/// key's own enclaves.
pub fn may_discard(carried: bool, audit_next_seq: u64, created_at: u64, now: u64, caller_is_tee: bool) -> Result<(), String> {
    if !carried {
        return Err("only a carried key can be discarded".into());
    }
    if !caller_is_tee {
        return Err("only one of the key's enclaves discards a carry".into());
    }
    if audit_next_seq > 1 {
        return Err("the key has been used since it was carried; it is not discarded".into());
    }
    if now > created_at.saturating_add(DISCARD_WINDOW_SECONDS) {
        return Err(format!("a carry is discarded within {DISCARD_WINDOW_SECONDS} seconds of its creation"));
    }
    Ok(())
}

/// The refusal for a widening change while a freeze holds.
pub const FROZEN: &str = "key is being moved; retry after the move";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_freeze_holds_until_expiry_or_a_version_change() {
        let (f, _) = start(None, 5, &[], 1000, 5, 600).unwrap();
        assert!(in_force(Some(f), 5, 1000));
        assert!(in_force(Some(f), 5, 1599));
        assert!(!in_force(Some(f), 5, 1600), "expiry releases it");
        assert!(!in_force(Some(f), 6, 1100), "a narrowing that moved the version ends it");
    }

    #[test]
    fn a_freeze_needs_the_current_version_a_bounded_length_and_no_other_freeze() {
        assert!(start(None, 5, &[], 1000, 4, 600).is_err());
        assert!(start(None, 5, &[], 1000, 5, 0).is_err());
        assert!(start(None, 5, &[], 1000, 5, 601).is_err());
        let (f, _) = start(None, 5, &[], 1000, 5, 600).unwrap();
        assert!(start(Some(f), 5, &[1000], 1100, 5, 60).is_err());
    }

    #[test]
    fn only_a_fresh_unused_carry_is_discarded_by_its_enclave() {
        may_discard(true, 1, 1000, 1900, true).unwrap();
        assert!(may_discard(false, 1, 1000, 1100, true).is_err(), "not a carry");
        assert!(may_discard(true, 1, 1000, 1100, false).is_err(), "not an enclave of the key");
        assert!(may_discard(true, 2, 1000, 1100, true).is_err(), "used since");
        assert!(may_discard(true, 1, 1000, 1901, true).is_err(), "past the window");
    }

    #[test]
    fn a_fourth_freeze_within_an_hour_is_refused() {
        let started = [1000, 1700, 2400];
        assert!(start(None, 5, &started, 3000, 5, 60).is_err());
        // An hour after the first, one slot is free again.
        let (_, kept) = start(None, 5, &started, 4600, 5, 60).unwrap();
        assert_eq!(kept, vec![1700, 2400, 4600]);
    }
}
