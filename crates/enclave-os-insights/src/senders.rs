// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Distinct senders per row and day (plan section 5, S1). A sender id (the
//! caller's verified subject or session id) is hashed with a random key made
//! for that day; the hashes live in a set per row, in memory only, and the
//! sets and the key are dropped when the day ends. Only the count is stored.
//! A restart loses the day's sets, so rows count fewer senders and are held
//! more: it fails safe.

use std::collections::{HashMap, HashSet};

use aws_lc_rs::hmac;

use crate::row::RowKey;

/// Most sender hashes kept in memory for one day, across all rows. Past it,
/// no new sender is counted: rows count fewer senders and are held more.
pub const MAX_TRACKED: usize = 200_000;

pub struct DaySenders {
    day: u32,
    key: hmac::Key,
    seen: HashMap<RowKey, HashSet<[u8; 16]>>,
    tracked: usize,
}

impl DaySenders {
    /// The sets for `day`, under a fresh random key the caller made for it.
    pub fn new(day: u32, random_key: [u8; 32]) -> DaySenders {
        DaySenders { day, key: hmac::Key::new(hmac::HMAC_SHA256, &random_key), seen: HashMap::new(), tracked: 0 }
    }

    pub fn day(&self) -> u32 {
        self.day
    }

    /// Whether `sender` is new for `row` today. `None` (no verified identity)
    /// is never a sender, so anonymous rows stay held.
    pub fn observe(&mut self, row: RowKey, sender: Option<&[u8]>) -> bool {
        let Some(id) = sender else { return false };
        let tag = hmac::sign(&self.key, id);
        let mut h = [0u8; 16];
        h.copy_from_slice(&tag.as_ref()[..16]);
        if self.tracked >= MAX_TRACKED {
            return false;
        }
        let new = self.seen.entry(row).or_default().insert(h);
        if new {
            self.tracked += 1;
        }
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sender_counts_once_per_row_and_day_and_anonymous_never() {
        let a = RowKey::call(1, 1, 1, true, [0; 4]);
        let b = RowKey::call(2, 1, 1, true, [0; 4]);
        let mut s = DaySenders::new(10, [7; 32]);
        assert!(s.observe(a, Some(b"alice")));
        assert!(!s.observe(a, Some(b"alice")));
        assert!(s.observe(b, Some(b"alice")));
        assert!(s.observe(a, Some(b"bob")));
        assert!(!s.observe(a, None));
        assert_eq!(s.day(), 10);
    }
}
