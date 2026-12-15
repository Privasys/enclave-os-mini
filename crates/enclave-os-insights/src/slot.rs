// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The fixed-size store (plan section 6): 90 daily slots then 92 weekly
//! slots, each a fixed table of `rows_per_slot` rows of 32 bytes behind a
//! 32-byte header. A slot is written whole, in place: nothing is appended and
//! the store never grows.

use crate::row::{Row, RowKey, KIND_OVERFLOW};
use crate::THRESHOLD;

/// Daily slots.
pub const DAILY_SLOTS: u32 = 90;
/// Weekly slots.
pub const WEEKLY_SLOTS: u32 = 92;
/// All slots.
pub const SLOTS: u32 = DAILY_SLOTS + WEEKLY_SLOTS;
/// Header size in bytes.
pub const HEADER: usize = 32;
const MAGIC: &[u8; 4] = b"PVIS";
const FORMAT: u8 = 1;

/// A day number: days since the Unix epoch.
pub fn day_of(unix_secs: u64) -> u32 {
    (unix_secs / 86_400) as u32
}
/// The week a day falls in.
pub fn week_of(day: u32) -> u32 {
    day / 7
}
/// The slot index a day's counts live in.
pub fn daily_slot(day: u32) -> u32 {
    day % DAILY_SLOTS
}
/// The slot index a week's counts live in.
pub fn weekly_slot(week: u32) -> u32 {
    DAILY_SLOTS + week % WEEKLY_SLOTS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    Day = 0,
    Week = 1,
}

/// One slot: its header and its fixed table of rows. The last row is the
/// overflow row: keys that find no free row are added there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub kind: SlotKind,
    /// The vocabulary version the rows index into.
    pub vocabulary: u32,
    /// The day (or week) number this slot holds; 0 for a never-used slot.
    pub period: u32,
    /// Times a key found no free row and went to the overflow row.
    pub overflow: u32,
    /// Reports dropped as duplicates (quality).
    pub duplicates: u32,
    /// Reports received (quality).
    pub batches: u32,
    rows: Vec<Row>,
    used: usize,
}

impl Slot {
    /// An empty slot of `rows_per_slot` rows (at least 1, the overflow row).
    pub fn empty(kind: SlotKind, vocabulary: u32, period: u32, rows_per_slot: u32) -> Slot {
        let n = rows_per_slot.max(1) as usize;
        let mut rows = vec![Row::EMPTY; n];
        rows[n - 1] = Row::overflow();
        Slot { kind, vocabulary, period, overflow: 0, duplicates: 0, batches: 0, rows, used: 0 }
    }

    /// The slot's size in bytes, known from `rows_per_slot` alone.
    pub fn size(rows_per_slot: u32) -> usize {
        HEADER + rows_per_slot.max(1) as usize * Row::SIZE
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::size(self.rows.len() as u32));
        out.extend_from_slice(MAGIC);
        out.push(FORMAT);
        out.push(self.kind as u8);
        out.extend_from_slice(&[0, 0]);
        for v in [self.vocabulary, self.period, self.used as u32, self.overflow, self.duplicates, self.batches] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for r in &self.rows {
            out.extend_from_slice(&r.encode());
        }
        out
    }

    /// Decode a slot. Its size must be exactly that of `rows_per_slot` rows and
    /// its header well formed; anything else is refused (the caller then counts
    /// the store unreadable and starts a fresh slot).
    pub fn decode(bytes: &[u8], rows_per_slot: u32) -> Result<Slot, String> {
        if bytes.len() != Self::size(rows_per_slot) {
            return Err(format!("insights slot: {} bytes, expected {}", bytes.len(), Self::size(rows_per_slot)));
        }
        if &bytes[0..4] != MAGIC || bytes[4] != FORMAT {
            return Err("insights slot: bad magic or format".into());
        }
        let kind = match bytes[5] {
            0 => SlotKind::Day,
            1 => SlotKind::Week,
            k => return Err(format!("insights slot: unknown kind {k}")),
        };
        let u = |i: usize| u32::from_le_bytes([bytes[8 + 4 * i], bytes[9 + 4 * i], bytes[10 + 4 * i], bytes[11 + 4 * i]]);
        let n = rows_per_slot.max(1) as usize;
        let used = u(2) as usize;
        if used > n - 1 {
            return Err("insights slot: more rows used than it holds".into());
        }
        let mut rows = Vec::with_capacity(n);
        for i in 0..n {
            let at = HEADER + i * Row::SIZE;
            rows.push(Row::decode(&bytes[at..at + Row::SIZE])?);
        }
        if rows[n - 1].key.kind() != KIND_OVERFLOW {
            return Err("insights slot: the last row is not the overflow row".into());
        }
        Ok(Slot { kind, vocabulary: u(0), period: u(1), overflow: u(3), duplicates: u(4), batches: u(5), rows, used })
    }

    /// The rows in use, then the overflow row.
    pub fn rows(&self) -> impl Iterator<Item = &Row> {
        self.rows[..self.used].iter().chain(std::iter::once(&self.rows[self.rows.len() - 1]))
    }

    /// The row for `key`, created if there is room, else the overflow row.
    pub fn row_mut(&mut self, key: RowKey) -> &mut Row {
        let cap = self.rows.len() - 1;
        if let Some(i) = self.rows[..self.used].iter().position(|r| r.key == key) {
            return &mut self.rows[i];
        }
        if self.used < cap {
            self.rows[self.used] = Row::new(key);
            self.used += 1;
            return &mut self.rows[self.used - 1];
        }
        self.overflow = self.overflow.saturating_add(1);
        &mut self.rows[cap]
    }

    /// Fold this day's visible rows into `week`: rows resting on fewer than
    /// [`THRESHOLD`] senders are dropped, never added (plan section 5, S2), so
    /// a weekly total never contains a held day-row.
    pub fn fold_into(&self, week: &mut Slot) {
        for r in self.rows[..self.used].iter().filter(|r| r.senders >= THRESHOLD) {
            let w = week.row_mut(r.key);
            w.count = w.count.saturating_add(r.count);
            // A weekly row's senders: the most any of its days had. Every day
            // folded in reached the threshold, so the week does too.
            w.senders = w.senders.max(r.senders);
            w.visible_secs = w.visible_secs.saturating_add(r.visible_secs);
            w.active_secs = w.active_secs.saturating_add(r.active_secs);
        }
        week.batches = week.batches.saturating_add(self.batches);
        week.duplicates = week.duplicates.saturating_add(self.duplicates);
        week.overflow = week.overflow.saturating_add(self.overflow);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::RowKey;

    fn key(route: u8) -> RowKey {
        RowKey::call(route, 1, 2, true, [0; 4])
    }

    #[test]
    fn slot_indexes_cover_182_slots_without_overlap() {
        assert_eq!(daily_slot(0), 0);
        assert_eq!(daily_slot(89), 89);
        assert_eq!(daily_slot(90), 0);
        assert_eq!(weekly_slot(0), 90);
        assert_eq!(weekly_slot(91), 181);
        assert_eq!(weekly_slot(92), 90);
        assert_eq!(day_of(86_400 * 20_000 + 5), 20_000);
        assert_eq!(week_of(20_000), 2_857);
    }

    #[test]
    fn a_slot_has_a_fixed_size_and_round_trips() {
        let mut s = Slot::empty(SlotKind::Day, 3, 20_000, 4);
        assert_eq!(s.encode().len(), Slot::size(4));
        assert_eq!(Slot::size(1_000), 32 + 32_000);
        assert_eq!(Slot::size(20_000), 32 + 640_000);
        s.row_mut(key(1)).count = 7;
        s.batches = 2;
        let back = Slot::decode(&s.encode(), 4).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.encode().len(), Slot::size(4));
    }

    #[test]
    fn a_full_slot_sends_new_keys_to_the_overflow_row_and_never_grows() {
        let mut s = Slot::empty(SlotKind::Day, 1, 1, 3); // 2 rows + overflow
        s.row_mut(key(1)).count += 1;
        s.row_mut(key(2)).count += 1;
        s.row_mut(key(3)).count += 1;
        s.row_mut(key(4)).count += 1;
        s.row_mut(key(1)).count += 1;
        assert_eq!(s.overflow, 2);
        let rows: Vec<_> = s.rows().map(|r| (r.key.kind(), r.count)).collect();
        assert_eq!(rows, vec![(1, 2), (1, 1), (KIND_OVERFLOW, 2)]);
        assert_eq!(s.encode().len(), Slot::size(3));
    }

    #[test]
    fn a_malformed_slot_is_refused() {
        let s = Slot::empty(SlotKind::Week, 1, 1, 4).encode();
        assert!(Slot::decode(&s, 5).is_err(), "wrong size");
        let mut bad = s.clone();
        bad[0] = b'X';
        assert!(Slot::decode(&bad, 4).is_err(), "magic");
        let mut bad = s.clone();
        bad[5] = 9;
        assert!(Slot::decode(&bad, 4).is_err(), "kind");
        let mut bad = s.clone();
        bad[16..20].copy_from_slice(&9u32.to_le_bytes());
        assert!(Slot::decode(&bad, 4).is_err(), "used beyond capacity");
        let mut bad = s;
        let last = HEADER + 3 * Row::SIZE;
        bad[last] = 1;
        assert!(Slot::decode(&bad, 4).is_err(), "overflow row replaced");
    }

    #[test]
    fn folding_drops_held_rows() {
        let mut day = Slot::empty(SlotKind::Day, 1, 7, 8);
        {
            let r = day.row_mut(key(1));
            r.count = 10;
            r.senders = THRESHOLD;
        }
        {
            let r = day.row_mut(key(2));
            r.count = 99;
            r.senders = THRESHOLD - 1;
        }
        let mut week = Slot::empty(SlotKind::Week, 1, 1, 8);
        day.fold_into(&mut week);
        day.fold_into(&mut week);
        let rows: Vec<_> = week.rows().filter(|r| r.key.kind() == 1).map(|r| (r.key, r.count, r.senders)).collect();
        assert_eq!(rows, vec![(key(1), 20, THRESHOLD)]);
    }
}
