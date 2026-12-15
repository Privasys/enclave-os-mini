// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! A row: a fixed 12-byte key of list indexes, then counters, 32 bytes in all.
//!
//! ```text
//! 0      kind (0 empty, 1 call, 2 app event, 0xFF overflow)
//! 1      call: route          event: kind
//! 2      call: status class   event: action
//! 3      call: latency bucket event: outcome
//! 4      call: signed in 1/2  event: latency bucket (0 none)
//! 5..9   dimension values (0 none, 1.. index, 0xFE unvouched)
//! 9..12  reserved, zero
//! 12..16 count            16..20 distinct senders (events: contributors)
//! 20..24 visible seconds  24..28 active seconds   28..32 reserved
//! ```

/// A row never used.
pub const KIND_EMPTY: u8 = 0;
/// A call the runtime measured (plan 4a).
pub const KIND_CALL: u8 = 1;
/// A count the app reported (plan 4c).
pub const KIND_EVENT: u8 = 2;
/// The overflow row: keys that found no free row.
pub const KIND_OVERFLOW: u8 = 0xFF;

/// A route (function or tool) the vocabulary does not list.
pub const OTHER: u8 = 0xFF;
/// A dimension value the app did not vouch for on the caller's session.
pub const UNVOUCHED: u8 = 0xFE;

/// Status classes of a call.
pub const STATUS_OK: u8 = 1;
pub const STATUS_APP_ERROR: u8 = 2;
pub const STATUS_REFUSED: u8 = 3;

/// Latency buckets: under 50 ms, 200 ms, 1 s, 5 s, more.
pub fn latency_bucket(ms: u64) -> u8 {
    match ms {
        0..=49 => 1,
        50..=199 => 2,
        200..=999 => 3,
        1_000..=4_999 => 4,
        _ => 5,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RowKey(pub [u8; 12]);

impl RowKey {
    /// A measured call.
    pub fn call(route: u8, status: u8, latency: u8, signed_in: bool, dims: [u8; 4]) -> RowKey {
        let mut k = [0u8; 12];
        k[0] = KIND_CALL;
        k[1] = route;
        k[2] = status;
        k[3] = latency;
        k[4] = if signed_in { 1 } else { 2 };
        k[5..9].copy_from_slice(&dims);
        RowKey(k)
    }

    /// An app-reported event.
    pub fn event(kind: u8, action: u8, outcome: u8, latency: u8, dims: [u8; 4]) -> RowKey {
        let mut k = [0u8; 12];
        k[0] = KIND_EVENT;
        k[1] = kind;
        k[2] = action;
        k[3] = outcome;
        k[4] = latency;
        k[5..9].copy_from_slice(&dims);
        RowKey(k)
    }

    pub fn kind(&self) -> u8 {
        self.0[0]
    }
    pub fn dims(&self) -> [u8; 4] {
        [self.0[5], self.0[6], self.0[7], self.0[8]]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub key: RowKey,
    pub count: u32,
    /// Distinct senders that day (calls), or the most contributors any report
    /// gave (app events). The threshold applies to it.
    pub senders: u32,
    pub visible_secs: u32,
    pub active_secs: u32,
}

impl Row {
    pub const SIZE: usize = 32;
    pub const EMPTY: Row = Row { key: RowKey([0; 12]), count: 0, senders: 0, visible_secs: 0, active_secs: 0 };

    pub fn new(key: RowKey) -> Row {
        Row { key, ..Row::EMPTY }
    }

    pub fn overflow() -> Row {
        let mut k = [0u8; 12];
        k[0] = KIND_OVERFLOW;
        Row::new(RowKey(k))
    }

    pub fn encode(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..12].copy_from_slice(&self.key.0);
        for (i, v) in [self.count, self.senders, self.visible_secs, self.active_secs].iter().enumerate() {
            b[12 + 4 * i..16 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    pub fn decode(b: &[u8]) -> Result<Row, String> {
        if b.len() != Self::SIZE {
            return Err("insights row: wrong size".into());
        }
        if !matches!(b[0], KIND_EMPTY | KIND_CALL | KIND_EVENT | KIND_OVERFLOW) || b[9..12] != [0, 0, 0] || b[28..32] != [0; 4] {
            return Err("insights row: malformed".into());
        }
        let u = |i: usize| u32::from_le_bytes([b[12 + 4 * i], b[13 + 4 * i], b[14 + 4 * i], b[15 + 4 * i]]);
        let mut key = [0u8; 12];
        key.copy_from_slice(&b[..12]);
        Ok(Row { key: RowKey(key), count: u(0), senders: u(1), visible_secs: u(2), active_secs: u(3) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_round_trip_and_bad_rows_are_refused() {
        let r = Row { key: RowKey::call(3, STATUS_OK, 2, true, [1, 0, UNVOUCHED, 0]), count: 9, senders: 6, visible_secs: 0, active_secs: 0 };
        assert_eq!(Row::decode(&r.encode()).unwrap(), r);
        let mut b = r.encode();
        b[0] = 7;
        assert!(Row::decode(&b).is_err());
        let mut b = r.encode();
        b[10] = 1;
        assert!(Row::decode(&b).is_err());
        assert!(Row::decode(&[0; 31]).is_err());
    }

    #[test]
    fn latency_buckets_follow_the_plan() {
        assert_eq!([0, 49, 50, 199, 200, 999, 1_000, 4_999, 5_000].map(latency_bucket), [1, 1, 2, 2, 3, 3, 4, 4, 5]);
    }
}
