// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! A short-lived cache of attestation server verdicts on a peer's evidence.
//!
//! Every policy evaluation for a TEE principal used to send the peer's quote
//! to each required attestation server. A client making many operations on
//! one connection then paid one outbound HTTPS round trip per operation, done
//! inline, which caps how many such operations a vault can serve per second.
//!
//! What is cached is only the servers' verdict on the quote (its signature,
//! collateral and the TCB status as reported). Everything else is checked on
//! every call by the caller, against the CURRENT policy: the platform list,
//! the acceptable TCB statuses, the measurement and the required OIDs. The
//! binding of the evidence to the connection is checked by the ingress server
//! before the evidence reaches a policy at all, so a cached verdict can never
//! stand in for it.
//!
//! The key covers the exact evidence bytes and the verification context (the
//! required servers and the platform list sent to them), so a change in
//! either never matches an older entry. Only a verdict every required server
//! confirmed is stored; failures are never cached. Entries live at most
//! [`MAX_TTL_SECS`], never beyond the evidence's own validity, and the cache
//! holds at most [`CAPACITY`] entries in enclave memory: nothing is persisted.

/// Longest an entry is kept.
pub const MAX_TTL_SECS: u64 = 300;

/// Most entries held; the least recently used goes first.
pub const CAPACITY: usize = 1024;

/// The bytes a cache key is the SHA-256 of: the evidence, the required
/// servers and the platform list, each length-prefixed so no two different
/// inputs share a preimage. The server and platform lists are sorted, as
/// their order does not change the verdict.
pub fn key_material(evidence: &[u8], servers: &[String], platforms: &[String]) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let mut servers: Vec<&str> = servers.iter().map(String::as_str).collect();
    servers.sort_unstable();
    servers.dedup();
    let mut platforms: Vec<String> = platforms.iter().map(|p| p.to_lowercase()).collect();
    platforms.sort_unstable();
    platforms.dedup();

    let mut out = Vec::with_capacity(evidence.len() + 64);
    out.extend_from_slice(b"vault-verdict-cache-v1");
    put(&mut out, evidence);
    out.extend_from_slice(&(servers.len() as u64).to_be_bytes());
    for s in servers {
        put(&mut out, s.as_bytes());
    }
    out.extend_from_slice(&(platforms.len() as u64).to_be_bytes());
    for p in &platforms {
        put(&mut out, p.as_bytes());
    }
    out
}

/// How long a verdict obtained at `now` may be kept: at most
/// [`MAX_TTL_SECS`], and never past `valid_until` (the evidence's own
/// expiry). `None` when nothing may be cached.
pub fn expiry(now: u64, valid_until: Option<u64>) -> Option<u64> {
    let cap = now.checked_add(MAX_TTL_SECS)?;
    let until = match valid_until {
        Some(v) => v.min(cap),
        None => return None, // evidence of unknown validity is never cached
    };
    (until > now).then_some(until)
}

struct Entry<V> {
    key: [u8; 32],
    verdicts: Vec<V>,
    expires_at: u64,
    last_used: u64,
}

/// The cache. Callers hold it behind a lock.
pub struct VerdictCache<V> {
    entries: Vec<Entry<V>>,
    capacity: usize,
    tick: u64,
    hits: u64,
    misses: u64,
}

impl<V: Clone> VerdictCache<V> {
    pub const fn new() -> Self {
        Self::with_capacity(CAPACITY)
    }

    pub const fn with_capacity(capacity: usize) -> Self {
        Self { entries: Vec::new(), capacity, tick: 0, hits: 0, misses: 0 }
    }

    /// The verdicts stored under `key`, if still valid at `now`.
    pub fn get(&mut self, key: &[u8; 32], now: u64) -> Option<Vec<V>> {
        self.entries.retain(|e| e.expires_at > now);
        self.tick += 1;
        let tick = self.tick;
        match self.entries.iter_mut().find(|e| &e.key == key) {
            Some(e) => {
                e.last_used = tick;
                self.hits += 1;
                Some(e.verdicts.clone())
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }

    /// Stores verdicts every required server confirmed, until `expires_at`.
    pub fn put(&mut self, key: [u8; 32], verdicts: Vec<V>, expires_at: u64, now: u64) {
        if self.capacity == 0 || expires_at <= now {
            return;
        }
        self.entries.retain(|e| e.expires_at > now && e.key != key);
        if self.entries.len() >= self.capacity {
            if let Some(i) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(i, _)| i)
            {
                self.entries.swap_remove(i);
            }
        }
        self.tick += 1;
        self.entries.push(Entry { key, verdicts, expires_at, last_used: self.tick });
    }

    /// (hits, misses) since start.
    pub fn counts(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

impl<V: Clone> Default for VerdictCache<V> {
    fn default() -> Self {
        Self::new()
    }
}

/// The one path a policy evaluation takes: verdicts from the cache, else
/// from `fetch` (stored only when it returns one verdict per required server
/// and the evidence's validity allows), then `checks` against the current
/// policy, on a hit exactly as on a miss.
///
/// The lock is not held during `fetch` (an outbound call). A poisoned lock
/// only disables the cache: every call then fetches. `on_fetch` runs after
/// each outbound fetch with the (hits, misses) counts, for the log.
#[allow(clippy::too_many_arguments)]
pub fn verdicts_then_checks<V: Clone>(
    cache: &std::sync::Mutex<VerdictCache<V>>,
    key: [u8; 32],
    now: Option<u64>,
    valid_until: Option<u64>,
    required_servers: usize,
    fetch: impl FnOnce() -> Result<Vec<V>, String>,
    on_fetch: impl FnOnce((u64, u64)),
    checks: impl FnOnce(&[V]) -> bool,
) -> bool {
    let cached = match (now, cache.lock()) {
        (Some(now), Ok(mut c)) => c.get(&key, now),
        _ => None,
    };
    let verdicts = match cached {
        Some(v) => v,
        None => {
            let v = match fetch() {
                Ok(v) => v,
                Err(_) => return false,
            };
            if let Ok(mut c) = cache.lock() {
                if let Some(now) = now {
                    if required_servers > 0 && v.len() == required_servers {
                        if let Some(until) = expiry(now, valid_until) {
                            c.put(key, v.clone(), until, now);
                        }
                    }
                }
                on_fetch(c.counts());
            }
            v
        }
    };
    checks(&verdicts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Clone, Debug, PartialEq)]
    struct V {
        tcb: &'static str,
        platform: &'static str,
    }

    /// Test keys: the preimage folded into 32 bytes (the vault uses SHA-256).
    fn k(material: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in material.iter().enumerate() {
            out[i % 32] = out[i % 32].wrapping_mul(31).wrapping_add(*b);
        }
        out
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// What the caller re-runs on every call, from the CURRENT policy.
    struct Policy {
        tcb_ok: Vec<&'static str>,
        platforms: Vec<&'static str>,
        measurement: &'static str,
    }
    fn checks<'a>(p: &'a Policy, measured: &'a str) -> impl FnOnce(&[V]) -> bool + 'a {
        move |vs: &[V]| {
            vs.iter().all(|v| p.tcb_ok.contains(&v.tcb) && p.platforms.contains(&v.platform))
                && p.measurement == measured
        }
    }

    fn good() -> Vec<V> {
        vec![V { tcb: "UpToDate", platform: "p1" }]
    }

    const NOW: u64 = 1_000_000;
    const VALID: Option<u64> = Some(NOW + 86_400);

    #[test]
    fn a_hit_skips_the_fetch() {
        let c = Mutex::new(VerdictCache::new());
        let key = k(&key_material(b"q", &s(&["a"]), &s(&["p1"])));
        let p = Policy { tcb_ok: vec!["UpToDate"], platforms: vec!["p1"], measurement: "m" };
        assert!(verdicts_then_checks(&c, key, Some(NOW), VALID, 1, || Ok(good()), |_| {}, checks(&p, "m")));
        assert!(verdicts_then_checks(&c, key, Some(NOW + 10), VALID, 1, || panic!("fetched on a hit"), |_| {}, checks(&p, "m")));
        assert_eq!(c.lock().unwrap().counts(), (1, 1));
    }

    #[test]
    fn a_hit_still_refuses_a_tcb_status_the_policy_now_refuses() {
        let c = Mutex::new(VerdictCache::new());
        let key = k(&key_material(b"q", &s(&["a"]), &s(&["p1"])));
        let p = Policy { tcb_ok: vec!["UpToDate"], platforms: vec!["p1"], measurement: "m" };
        assert!(verdicts_then_checks(&c, key, Some(NOW), VALID, 1, || Ok(good()), |_| {}, checks(&p, "m")));
        let tightened = Policy { tcb_ok: vec!["SomethingElse"], ..p };
        assert!(!verdicts_then_checks(&c, key, Some(NOW + 1), VALID, 1, || panic!("fetched"), |_| {}, checks(&tightened, "m")));
    }

    #[test]
    fn a_hit_still_refuses_a_platform_not_allowed() {
        let c = Mutex::new(VerdictCache::new());
        let key = k(&key_material(b"q", &s(&["a"]), &[]));
        let p = Policy { tcb_ok: vec!["UpToDate"], platforms: vec!["p1"], measurement: "m" };
        assert!(verdicts_then_checks(&c, key, Some(NOW), VALID, 1, || Ok(good()), |_| {}, checks(&p, "m")));
        let other = Policy { platforms: vec!["p2"], ..p };
        assert!(!verdicts_then_checks(&c, key, Some(NOW + 1), VALID, 1, || panic!("fetched"), |_| {}, checks(&other, "m")));
    }

    #[test]
    fn a_hit_still_refuses_a_wrong_measurement() {
        let c = Mutex::new(VerdictCache::new());
        let key = k(&key_material(b"q", &s(&["a"]), &[]));
        let p = Policy { tcb_ok: vec!["UpToDate"], platforms: vec!["p1"], measurement: "m" };
        assert!(verdicts_then_checks(&c, key, Some(NOW), VALID, 1, || Ok(good()), |_| {}, checks(&p, "m")));
        assert!(!verdicts_then_checks(&c, key, Some(NOW + 1), VALID, 1, || panic!("fetched"), |_| {}, checks(&p, "other")));
    }

    #[test]
    fn the_key_changes_with_the_evidence_the_servers_or_the_platforms() {
        let base = key_material(b"q", &s(&["a", "b"]), &s(&["p1"]));
        assert_ne!(base, key_material(b"q2", &s(&["a", "b"]), &s(&["p1"])));
        assert_ne!(base, key_material(b"q", &s(&["a"]), &s(&["p1"])));
        assert_ne!(base, key_material(b"q", &s(&["a", "b", "c"]), &s(&["p1"])));
        assert_ne!(base, key_material(b"q", &s(&["a", "b"]), &s(&["p2"])));
        assert_ne!(base, key_material(b"q", &s(&["a", "b"]), &[]));
        // Order and case of the lists do not matter.
        assert_eq!(base, key_material(b"q", &s(&["b", "a"]), &s(&["P1"])));
        // Length prefixes: moving bytes between fields changes the key.
        assert_ne!(key_material(b"ab", &s(&["c"]), &[]), key_material(b"a", &s(&["bc"]), &[]));
    }

    #[test]
    fn failures_are_never_cached() {
        let c: Mutex<VerdictCache<V>> = Mutex::new(VerdictCache::new());
        let key = k(b"x");
        let p = Policy { tcb_ok: vec!["UpToDate"], platforms: vec!["p1"], measurement: "m" };
        assert!(!verdicts_then_checks(&c, key, Some(NOW), VALID, 1, || Err("down".into()), |_| {}, checks(&p, "m")));
        assert_eq!(c.lock().unwrap().len(), 0);
        let mut fetched = false;
        assert!(verdicts_then_checks(&c, key, Some(NOW + 1), VALID, 1, || { fetched = true; Ok(good()) }, |_| {}, checks(&p, "m")));
        assert!(fetched);
    }

    #[test]
    fn a_verdict_short_of_every_required_server_is_not_cached() {
        let c = Mutex::new(VerdictCache::new());
        let key = k(b"x");
        let p = Policy { tcb_ok: vec!["UpToDate"], platforms: vec!["p1"], measurement: "m" };
        verdicts_then_checks(&c, key, Some(NOW), VALID, 2, || Ok(good()), |_| {}, checks(&p, "m"));
        assert_eq!(c.lock().unwrap().len(), 0);
    }

    #[test]
    fn entries_expire_at_the_ttl_or_the_evidence_validity() {
        assert_eq!(expiry(NOW, Some(NOW + 86_400)), Some(NOW + MAX_TTL_SECS));
        assert_eq!(expiry(NOW, Some(NOW + 60)), Some(NOW + 60));
        assert_eq!(expiry(NOW, Some(NOW)), None);
        assert_eq!(expiry(NOW, None), None);

        let c = Mutex::new(VerdictCache::new());
        let key = k(b"x");
        let p = Policy { tcb_ok: vec!["UpToDate"], platforms: vec!["p1"], measurement: "m" };
        verdicts_then_checks(&c, key, Some(NOW), Some(NOW + 60), 1, || Ok(good()), |_| {}, checks(&p, "m"));
        assert!(c.lock().unwrap().get(&key, NOW + 59).is_some());
        assert!(c.lock().unwrap().get(&key, NOW + 60).is_none());
        verdicts_then_checks(&c, key, Some(NOW), VALID, 1, || Ok(good()), |_| {}, checks(&p, "m"));
        assert!(c.lock().unwrap().get(&key, NOW + MAX_TTL_SECS - 1).is_some());
        assert!(c.lock().unwrap().get(&key, NOW + MAX_TTL_SECS).is_none());
    }

    #[test]
    fn evidence_of_unknown_validity_is_not_cached() {
        let c = Mutex::new(VerdictCache::new());
        let p = Policy { tcb_ok: vec!["UpToDate"], platforms: vec!["p1"], measurement: "m" };
        verdicts_then_checks(&c, k(b"x"), Some(NOW), None, 1, || Ok(good()), |_| {}, checks(&p, "m"));
        assert_eq!(c.lock().unwrap().len(), 0);
    }

    #[test]
    fn the_least_recently_used_entry_goes_first() {
        let mut c = VerdictCache::with_capacity(2);
        c.put(k(b"a"), good(), NOW + 100, NOW);
        c.put(k(b"b"), good(), NOW + 100, NOW);
        assert!(c.get(&k(b"a"), NOW).is_some()); // a is now more recent than b
        c.put(k(b"c"), good(), NOW + 100, NOW);
        assert_eq!(c.len(), 2);
        assert!(c.get(&k(b"a"), NOW).is_some());
        assert!(c.get(&k(b"b"), NOW).is_none());
        assert!(c.get(&k(b"c"), NOW).is_some());
    }
}
