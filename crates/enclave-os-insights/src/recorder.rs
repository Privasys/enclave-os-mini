// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Counting one app's calls (plan 4a; section 11, item 2): today's slot and
//! today's senders in memory, and the health totals since the last read.
//! Storing slots is the caller's: a finished day is handed over by
//! [`Recorder::take_finished`].

use crate::row::{latency_bucket, RowKey, STATUS_APP_ERROR, STATUS_OK, STATUS_REFUSED};
use crate::senders::DaySenders;
use crate::slot::{day_of, Slot, SlotKind};
use crate::vocab::Vocabulary;

/// Finished days kept for the caller to store; past this the oldest is
/// dropped (counted in [`Health::days_dropped`]).
pub const MAX_FINISHED: usize = 8;

/// A random key for a new day's senders, from AWS-LC's generator; `None` if
/// it fails (that day then counts no sender, which only holds more back).
pub fn fresh_day_key() -> Option<[u8; 32]> {
    let mut k = [0u8; 32];
    aws_lc_rs::rand::fill(&mut k).ok()?;
    Some(k)
}

/// One measured call.
pub struct Call<'a> {
    /// The function or tool name the caller asked for (its own words: a name
    /// the vocabulary does not list counts as `other`).
    pub route: &'a str,
    /// [`STATUS_OK`], [`STATUS_APP_ERROR`] or [`STATUS_REFUSED`].
    pub status: u8,
    pub latency_ms: u64,
    /// The verified identity of the caller, if any: signed in, and a sender.
    pub sender: Option<&'a [u8]>,
    /// Vouched dimension values (0 none).
    pub dims: [u8; 4],
}

/// Health totals, no dimensions (plan section 8): what Monitoring may see.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Health {
    pub requests: u64,
    pub anonymous_requests: u64,
    pub ok: u64,
    pub app_error: u64,
    pub refused: u64,
    /// Under 50 ms, 200 ms, 1 s, 5 s, more.
    pub latency_buckets: [u64; 5],
    /// Calls that found no free row (the slot's overflow row took them).
    pub overflow_rows: u64,
    /// Finished days dropped before the caller stored them.
    pub days_dropped: u64,
}

pub struct Recorder {
    vocab: Vocabulary,
    /// Today's slot, and its senders (none when no random key could be made
    /// for the day: then no sender is counted and every row stays held).
    today: Option<(Slot, Option<DaySenders>)>,
    finished: Vec<Slot>,
    health: Health,
}

impl Recorder {
    pub fn new(vocab: Vocabulary) -> Recorder {
        Recorder { vocab, today: None, finished: Vec::new(), health: Health::default() }
    }

    pub fn vocabulary(&self) -> &Vocabulary {
        &self.vocab
    }

    /// Count `call` at `now_secs` (trusted time). `fresh_key` makes the random
    /// key for a new day's senders ([`fresh_day_key`]); `None` counts no sender
    /// that day.
    pub fn record_call(&mut self, now_secs: u64, call: &Call, fresh_key: &mut dyn FnMut() -> Option<[u8; 32]>) {
        self.roll_to(day_of(now_secs), fresh_key);
        let latency = latency_bucket(call.latency_ms);
        let h = &mut self.health;
        h.requests = h.requests.saturating_add(1);
        if call.sender.is_none() {
            h.anonymous_requests = h.anonymous_requests.saturating_add(1);
        }
        match call.status {
            STATUS_OK => h.ok = h.ok.saturating_add(1),
            STATUS_APP_ERROR => h.app_error = h.app_error.saturating_add(1),
            STATUS_REFUSED => h.refused = h.refused.saturating_add(1),
            _ => {}
        }
        let b = &mut h.latency_buckets[(latency as usize).clamp(1, 5) - 1];
        *b = b.saturating_add(1);

        let key = RowKey::call(self.vocab.route(call.route), call.status, latency, call.sender.is_some(), call.dims);
        let Some((slot, senders)) = self.today.as_mut() else { return };
        let new_sender = senders.as_mut().map_or(false, |s| s.observe(key, call.sender));
        let overflow_before = slot.overflow;
        let row = slot.row_mut(key);
        row.count = row.count.saturating_add(1);
        if new_sender {
            row.senders = row.senders.saturating_add(1);
        }
        if slot.overflow != overflow_before {
            self.health.overflow_rows = self.health.overflow_rows.saturating_add(1);
        }
    }

    /// Move to `day`: the current day is finished and a fresh slot and fresh
    /// senders start. A clock that goes back keeps counting into the current
    /// day; it never reopens an older one.
    fn roll_to(&mut self, day: u32, fresh_key: &mut dyn FnMut() -> Option<[u8; 32]>) {
        if let Some((slot, _)) = &self.today {
            if day <= slot.period {
                return;
            }
        }
        if let Some((slot, _)) = self.today.take() {
            if self.finished.len() >= MAX_FINISHED {
                self.finished.remove(0);
                self.health.days_dropped = self.health.days_dropped.saturating_add(1);
            }
            self.finished.push(slot);
        }
        let slot = Slot::empty(SlotKind::Day, self.vocab.version, day, self.vocab.rows_per_slot);
        self.today = Some((slot, fresh_key().map(|k| DaySenders::new(day, k))));
    }

    /// Today's slot, if any call was counted since the start.
    pub fn today(&self) -> Option<&Slot> {
        self.today.as_ref().map(|(s, _)| s)
    }

    /// The finished days not yet handed over, oldest first.
    pub fn take_finished(&mut self) -> Vec<Slot> {
        std::mem::take(&mut self.finished)
    }

    /// The health totals since the last call, then zero.
    pub fn take_health(&mut self) -> Health {
        std::mem::take(&mut self.health)
    }

    pub fn health(&self) -> &Health {
        &self.health
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::OTHER;

    fn vocab(rows: u32) -> Vocabulary {
        let j = format!(r#"{{"vocabulary":3,"routes":["search","export"],"rows_per_slot":{rows}}}"#);
        Vocabulary::parse(j.as_bytes()).unwrap()
    }

    fn call<'a>(route: &'a str, status: u8, ms: u64, sender: Option<&'a [u8]>) -> Call<'a> {
        Call { route, status, latency_ms: ms, sender, dims: [0; 4] }
    }

    const DAY: u64 = 86_400;

    #[test]
    fn calls_count_per_row_and_each_sender_once_a_day() {
        let mut keys = 0u8;
        let mut fresh = || {
            keys += 1;
            Some([keys; 32])
        };
        let mut r = Recorder::new(vocab(16));
        let t = 20_000 * DAY + 10;
        r.record_call(t, &call("search", STATUS_OK, 10, Some(b"alice")), &mut fresh);
        r.record_call(t + 1, &call("search", STATUS_OK, 20, Some(b"alice")), &mut fresh);
        r.record_call(t + 2, &call("search", STATUS_OK, 30, Some(b"bob")), &mut fresh);
        r.record_call(t + 3, &call("search", STATUS_OK, 40, None), &mut fresh);
        let slot = r.today().unwrap();
        assert_eq!(slot.period, 20_000);
        assert_eq!(slot.vocabulary, 3);
        let route = r.vocabulary().route("search");
        let signed = slot.rows().find(|x| x.key == RowKey::call(route, STATUS_OK, 1, true, [0; 4])).unwrap();
        assert_eq!((signed.count, signed.senders), (3, 2));
        // Anonymous calls are counted but never a sender, so their row stays held.
        let anon = slot.rows().find(|x| x.key == RowKey::call(route, STATUS_OK, 1, false, [0; 4])).unwrap();
        assert_eq!((anon.count, anon.senders), (1, 0));
        assert_eq!(keys, 1);
    }

    #[test]
    fn an_unlisted_function_counts_as_other() {
        let mut r = Recorder::new(vocab(16));
        r.record_call(5 * DAY, &call("drop_tables", STATUS_REFUSED, 1, None), &mut || Some([1; 32]));
        let slot = r.today().unwrap();
        assert!(slot.rows().any(|x| x.key == RowKey::call(OTHER, STATUS_REFUSED, 1, false, [0; 4]) && x.count == 1));
    }

    #[test]
    fn a_new_day_hands_over_the_old_slot_with_a_fresh_senders_key() {
        let mut keys = 0u8;
        let mut fresh = || {
            keys += 1;
            Some([keys; 32])
        };
        let mut r = Recorder::new(vocab(16));
        r.record_call(7 * DAY + 5, &call("export", STATUS_OK, 10, Some(b"alice")), &mut fresh);
        r.record_call(8 * DAY + 5, &call("export", STATUS_OK, 10, Some(b"alice")), &mut fresh);
        let done = r.take_finished();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].period, 7);
        assert_eq!(r.today().unwrap().period, 8);
        // Alice is a sender again on the new day.
        let route = r.vocabulary().route("export");
        let row = r.today().unwrap().rows().find(|x| x.key == RowKey::call(route, STATUS_OK, 1, true, [0; 4])).unwrap();
        assert_eq!((row.count, row.senders), (1, 1));
        assert_eq!(keys, 2);
        assert!(r.take_finished().is_empty());
    }

    #[test]
    fn a_clock_that_goes_back_never_reopens_an_older_day() {
        let mut r = Recorder::new(vocab(16));
        r.record_call(9 * DAY, &call("search", STATUS_OK, 10, None), &mut || Some([1; 32]));
        r.record_call(8 * DAY, &call("search", STATUS_OK, 10, None), &mut || Some([2; 32]));
        assert_eq!(r.today().unwrap().period, 9);
        assert!(r.take_finished().is_empty());
    }

    #[test]
    fn unstored_days_beyond_the_bound_are_dropped_and_counted() {
        let mut r = Recorder::new(vocab(16));
        for d in 0..(MAX_FINISHED as u64 + 3) {
            r.record_call((100 + d) * DAY, &call("search", STATUS_OK, 10, None), &mut || Some([1; 32]));
        }
        let done = r.take_finished();
        assert_eq!(done.len(), MAX_FINISHED);
        assert_eq!(done[0].period, 102);
        assert_eq!(r.health().days_dropped, 2);
    }

    #[test]
    fn health_counts_status_latency_anonymous_and_overflow_then_resets() {
        // Two rows per slot: one usable row, then the overflow row.
        let mut r = Recorder::new(vocab(2));
        let t = 3 * DAY;
        r.record_call(t, &call("search", STATUS_OK, 10, Some(b"a")), &mut || Some([1; 32]));
        r.record_call(t, &call("export", STATUS_APP_ERROR, 300, None), &mut || Some([1; 32]));
        r.record_call(t, &call("search", STATUS_REFUSED, 9_000, None), &mut || Some([1; 32]));
        let h = r.take_health();
        assert_eq!((h.requests, h.anonymous_requests), (3, 2));
        assert_eq!((h.ok, h.app_error, h.refused), (1, 1, 1));
        assert_eq!(h.latency_buckets, [1, 0, 1, 0, 1]);
        assert_eq!(h.overflow_rows, 2);
        assert_eq!(r.take_health(), Health::default());
    }

    #[test]
    fn a_day_without_a_key_counts_calls_but_no_sender() {
        let mut r = Recorder::new(vocab(16));
        r.record_call(4 * DAY, &call("search", STATUS_OK, 10, Some(b"alice")), &mut || None);
        let route = r.vocabulary().route("search");
        let row = r.today().unwrap().rows().find(|x| x.key == RowKey::call(route, STATUS_OK, 1, true, [0; 4])).unwrap();
        assert_eq!((row.count, row.senders), (1, 0));
        assert!(fresh_day_key().is_some());
    }
}
