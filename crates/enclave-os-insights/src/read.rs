// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Reads (plan sections 5 and 7). The threshold applies to each stored row
//! first: a row resting on fewer than [`THRESHOLD`] senders is counted in
//! `held` and never feeds any total, under any period or filter, so "30 days
//! minus 29 days" or "all roles minus one role" cannot reveal it.

use std::collections::BTreeMap;

use crate::row::{RowKey, KIND_OVERFLOW};
use crate::slot::Slot;
use crate::THRESHOLD;

/// Which rows a read sums.
#[derive(Clone, Copy, Debug, Default)]
pub struct Filter {
    /// [`crate::row::KIND_CALL`] or [`crate::row::KIND_EVENT`].
    pub kind: u8,
    /// For each dimension, the value index to keep, or `None` for all
    /// (summed into one line).
    pub dims: [Option<u8>; 4],
}

/// What a read returns: lines of counts and the quality figures. Nothing in it
/// names a sender.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Summed counts by key, dimensions not filtered on collapsed to 0.
    pub lines: BTreeMap<RowKey, u64>,
    /// Stored rows held back by the threshold.
    pub held: u32,
    /// Keys that found no free row (from the slots' headers).
    pub overflow: u64,
    /// The overflow rows' counts.
    pub overflow_count: u64,
    pub duplicates: u64,
    pub batches: u64,
}

/// Sum the rows of `slots` that belong to `vocabulary`. Slots of another
/// vocabulary are skipped: counts of different vocabularies never merge.
pub fn aggregate<'a>(slots: impl IntoIterator<Item = &'a Slot>, vocabulary: u32, f: &Filter) -> Report {
    let mut rep = Report::default();
    for s in slots.into_iter().filter(|s| s.vocabulary == vocabulary) {
        rep.overflow += u64::from(s.overflow);
        rep.duplicates += u64::from(s.duplicates);
        rep.batches += u64::from(s.batches);
        for r in s.rows() {
            if r.key.kind() == KIND_OVERFLOW {
                rep.overflow_count += u64::from(r.count);
                continue;
            }
            if r.key.kind() != f.kind {
                continue;
            }
            if r.senders < THRESHOLD {
                rep.held += 1;
                continue;
            }
            let dims = r.key.dims();
            if (0..4).any(|i| f.dims[i].is_some_and(|v| dims[i] != v)) {
                continue;
            }
            let mut k = r.key;
            for i in 0..4 {
                if f.dims[i].is_none() {
                    k.0[5 + i] = 0;
                }
            }
            *rep.lines.entry(k).or_default() += u64::from(r.count);
        }
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::{RowKey, KIND_CALL, STATUS_OK};
    use crate::slot::{Slot, SlotKind};

    fn day(vocab: u32, rows: &[(u8, u8, u32, u32)]) -> Slot {
        let mut s = Slot::empty(SlotKind::Day, vocab, 1, 16);
        for &(route, role, count, senders) in rows {
            let r = s.row_mut(RowKey::call(route, STATUS_OK, 1, true, [role, 0, 0, 0]));
            r.count = count;
            r.senders = senders;
        }
        s
    }

    #[test]
    fn held_rows_never_feed_a_total_under_any_filter() {
        // Route 1: role 1 visible (5 senders), role 2 held (1 sender).
        let s = day(1, &[(1, 1, 100, 5), (1, 2, 3, 1)]);
        let all = aggregate([&s], 1, &Filter { kind: KIND_CALL, dims: [None; 4] });
        assert_eq!(all.lines.values().copied().collect::<Vec<_>>(), vec![100], "the held role is not in the total");
        assert_eq!(all.held, 1);
        let role2 = aggregate([&s], 1, &Filter { kind: KIND_CALL, dims: [Some(2), None, None, None] });
        assert!(role2.lines.is_empty(), "a filter on the held value shows nothing");
        let role1 = aggregate([&s], 1, &Filter { kind: KIND_CALL, dims: [Some(1), None, None, None] });
        assert_eq!(role1.lines.values().sum::<u64>(), all.lines.values().sum::<u64>(), "all minus role 1 reveals nothing");
    }

    #[test]
    fn longer_periods_minus_shorter_reveal_nothing() {
        let d1 = day(1, &[(1, 0, 50, 9)]);
        let d2 = day(1, &[(1, 0, 4, 2)]);
        let two = aggregate([&d1, &d2], 1, &Filter { kind: KIND_CALL, dims: [None; 4] });
        let one = aggregate([&d1], 1, &Filter { kind: KIND_CALL, dims: [None; 4] });
        assert_eq!(two.lines, one.lines);
        assert_eq!(two.held, 1);
    }

    #[test]
    fn vocabularies_never_merge_and_overflow_is_reported() {
        let mut a = day(1, &[(1, 0, 10, 5)]);
        let b = day(2, &[(1, 0, 10, 5)]);
        a.overflow = 3;
        let rep = aggregate([&a, &b], 1, &Filter { kind: KIND_CALL, dims: [None; 4] });
        assert_eq!(rep.lines.values().sum::<u64>(), 10);
        assert_eq!(rep.overflow, 3);
    }
}
