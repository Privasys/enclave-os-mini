// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! JWKS fetching and caching for JWT signature verification.
//!
//! Lazily fetches JWKS from an OIDC provider's well-known endpoint (or an
//! explicit `jwks_uri`), caches the keys in memory, and re-fetches when the TTL
//! expires. Lives here (not in `common`) because it needs `https_fetch`, and
//! `egress` depends on `common` rather than the reverse. Both the WASM runtime
//! and the vault crate verify JWTs through this module.

use std::collections::BTreeMap;
use std::string::String;
use std::sync::Mutex;

use enclave_os_common::jwks::{extract_jwt_kid, JwksCache};

use crate::client::{https_fetch, mozilla_root_store};
use crate::ttl_cache::TtlMap;

/// Cache TTL — keys are re-fetched after this many seconds.
const JWKS_CACHE_TTL_SECS: u64 = 3600; // 1 hour

/// How long a discovered JWKS URI is reused before discovery runs again.
const DISCOVERY_TTL_SECS: u64 = 3600;

/// How long a failed discovery or JWKS fetch is answered from memory (the
/// same error) before the provider is contacted again.
const FAILURE_TTL_SECS: u64 = 30;

/// Most issuers (discovery) and URIs (failures) remembered.
const MAX_REMEMBERED: usize = 256;

/// Most key sets cached (wire formats §3.4). A key's owner chooses its
/// providers, so the vault never keeps an unbounded number: past the cap, the
/// key set fetched longest ago is dropped, and fetched again when next needed.
const MAX_KEY_SETS: usize = 256;

/// Largest discovery document or key set accepted (wire formats §3.4).
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;

/// Most keys a key set may hold (wire formats §3.4).
const MAX_KEYS_PER_SET: usize = 20;

/// Refuse a provider document larger than [`MAX_DOCUMENT_BYTES`].
fn check_size(what: &str, url: &str, len: usize) -> Result<(), String> {
    if len > MAX_DOCUMENT_BYTES {
        return Err(format!("{what} from {url} is larger than {MAX_DOCUMENT_BYTES} bytes"));
    }
    Ok(())
}

/// Refuse a key set with more than [`MAX_KEYS_PER_SET`] keys.
fn check_key_count(body: &[u8]) -> Result<(), String> {
    let doc: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("JWKS JSON parse failed: {e}"))?;
    let n = doc.get("keys").and_then(|k| k.as_array()).map(|k| k.len()).unwrap_or(0);
    if n > MAX_KEYS_PER_SET {
        return Err(format!("JWKS has {n} keys, more than {MAX_KEYS_PER_SET}"));
    }
    Ok(())
}

/// Make room for one more key set: while the store is full, drop the one
/// fetched longest ago.
fn evict_for(store: &mut BTreeMap<String, CacheEntry>, incoming: &str) {
    while store.len() >= MAX_KEY_SETS && !store.contains_key(incoming) {
        let oldest = store
            .iter()
            .min_by_key(|(_, e)| e.fetched_at)
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                store.remove(&k);
            }
            None => break,
        }
    }
}

/// Issuer → JWKS URI found by OIDC discovery.
static DISCOVERED: Mutex<TtlMap<String>> = Mutex::new(TtlMap::new(MAX_REMEMBERED));

/// Recent failures by what failed (`discovery:<issuer>`, `jwks:<uri>`).
static FAILURES: Mutex<TtlMap<String>> = Mutex::new(TtlMap::new(MAX_REMEMBERED));

/// Trusted time, or the fetcher fails closed.
fn now_secs() -> Result<u64, String> {
    enclave_os_common::ocall::get_current_time()
        .map_err(|_| "JWKS cache: no trusted time".to_string())
}

/// Run `f` unless `key` failed less than [`FAILURE_TTL_SECS`] ago (then
/// that error is returned again); a new failure is remembered.
fn unless_recently_failed<T>(key: &str, now: u64, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if let Some(e) = FAILURES.lock().unwrap_or_else(|e| e.into_inner()).get(key, now) {
        return Err(e.clone());
    }
    let result = f();
    let mut failures = FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    match &result {
        Ok(_) => failures.remove(key),
        Err(e) => failures.insert(key, e.clone(), now, FAILURE_TTL_SECS),
    }
    result
}

/// Per-issuer cached JWKS entry.
struct CacheEntry {
    cache: JwksCache,
    fetched_at: u64,
    /// Whether this key set was already re-fetched for an unknown `kid`.
    /// At most one such re-fetch per cache window, so tokens naming unknown
    /// keys cannot drive fetches on demand.
    refetched_for_kid: bool,
}

/// Global JWKS cache keyed by JWKS URI. Thread-safe via Mutex; the SGX enclave
/// processes requests on a single thread, so contention is minimal.
static JWKS_STORE: Mutex<Option<BTreeMap<String, CacheEntry>>> = Mutex::new(None);

fn ensure_store() {
    let mut store = JWKS_STORE.lock().unwrap_or_else(|e| e.into_inner());
    if store.is_none() {
        *store = Some(BTreeMap::new());
    }
}

/// Discover the JWKS URI from `{issuer}/.well-known/openid-configuration`.
fn discover_jwks_uri(issuer: &str) -> Result<String, String> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let resp = https_fetch(
        "GET",
        &url,
        &[("Accept".into(), "application/json".into())],
        None,
        mozilla_root_store(),
        None,
    )?;

    if resp.status != 200 {
        return Err(format!(
            "OIDC discovery failed: {} returned HTTP {}",
            url, resp.status
        ));
    }

    check_size("OIDC discovery", &url, resp.body.len())?;
    let doc: serde_json::Value = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("OIDC discovery JSON: {e}"))?;

    doc.get("jwks_uri")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("OIDC discovery: missing 'jwks_uri' in {url}"))
}

/// Fetch JWKS JSON from a URI and parse it into a [`JwksCache`].
fn fetch_jwks(jwks_uri: &str) -> Result<JwksCache, String> {
    let resp = https_fetch(
        "GET",
        jwks_uri,
        &[("Accept".into(), "application/json".into())],
        None,
        mozilla_root_store(),
        None,
    )?;

    if resp.status != 200 {
        return Err(format!(
            "JWKS fetch failed: {} returned HTTP {}",
            jwks_uri, resp.status
        ));
    }

    check_size("JWKS", jwks_uri, resp.body.len())?;
    check_key_count(&resp.body)?;
    JwksCache::from_json(&resp.body)
}

/// Resolve the JWKS URI: explicit `jwks_uri` if non-empty, else OIDC
/// discovery, whose answer is reused for [`DISCOVERY_TTL_SECS`].
fn resolve_jwks_uri(issuer: &str, jwks_uri: &str) -> Result<String, String> {
    if !jwks_uri.is_empty() {
        return Ok(jwks_uri.to_string());
    }
    let now = now_secs()?;
    if let Some(uri) = DISCOVERED.lock().unwrap_or_else(|e| e.into_inner()).get(issuer, now) {
        return Ok(uri.clone());
    }
    let uri = unless_recently_failed(&format!("discovery:{issuer}"), now, || discover_jwks_uri(issuer))?;
    DISCOVERED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(issuer, uri.clone(), now, DISCOVERY_TTL_SECS);
    Ok(uri)
}

/// Get or fetch a [`JwksCache`] for the given JWKS URI (TTL-based expiry).
fn get_or_fetch_cache(jwks_uri: &str) -> Result<(), String> {
    ensure_store();
    // A 0 here would keep a cached key set "fresh" for ever (a rotated-out
    // key would stay trusted); without trusted time, fail closed.
    let now = now_secs()?;

    let needs_fetch = {
        let store = JWKS_STORE.lock().unwrap_or_else(|e| e.into_inner());
        match store.as_ref().and_then(|s| s.get(jwks_uri)) {
            Some(entry) if now < entry.fetched_at + JWKS_CACHE_TTL_SECS => false,
            _ => true,
        }
    };

    if needs_fetch {
        let cache = unless_recently_failed(&format!("jwks:{jwks_uri}"), now, || fetch_jwks(jwks_uri))?;
        let mut store = JWKS_STORE.lock().unwrap_or_else(|e| e.into_inner());
        let store = store.as_mut().unwrap();
        evict_for(store, jwks_uri);
        store.insert(
            jwks_uri.to_string(),
            CacheEntry {
                cache,
                fetched_at: now,
                refetched_for_kid: false,
            },
        );
    }

    Ok(())
}

/// Re-fetch the key set once per cache window when `kid` is not in it (the
/// issuer rotated its keys since the last fetch). Further unknown `kid`s in
/// the same window are left to fail.
fn refetch_once_for_unknown_kid(jwks_uri: &str, kid: &str) -> Result<(), String> {
    let now = now_secs()?;
    {
        let store = JWKS_STORE.lock().unwrap_or_else(|e| e.into_inner());
        match store.as_ref().and_then(|s| s.get(jwks_uri)) {
            Some(entry) if entry.cache.verifier(kid).is_ok() || entry.refetched_for_kid => return Ok(()),
            Some(_) => {}
            None => return Ok(()),
        }
    }
    let fetched = unless_recently_failed(&format!("jwks:{jwks_uri}"), now, || fetch_jwks(jwks_uri));
    let mut store = JWKS_STORE.lock().unwrap_or_else(|e| e.into_inner());
    let store = store.as_mut().unwrap();
    match fetched {
        Ok(cache) => {
            evict_for(store, jwks_uri);
            store.insert(jwks_uri.to_string(), CacheEntry { cache, fetched_at: now, refetched_for_kid: true });
        }
        Err(_) => {
            if let Some(entry) = store.get_mut(jwks_uri) {
                entry.refetched_for_kid = true;
            }
        }
    }
    Ok(())
}

/// Verify a JWT against the issuer's JWKS (signature + `kid` lookup, rejecting
/// `alg:none`) and decode its claims into `T`.
pub fn verify_jwt_with_jwks<T: serde::de::DeserializeOwned>(
    token: &str,
    issuer: &str,
    jwks_uri: &str,
) -> Result<T, String> {
    let kid = extract_jwt_kid(token)?;
    let resolved_uri = resolve_jwks_uri(issuer, jwks_uri)?;
    get_or_fetch_cache(&resolved_uri)?;
    if let Some(k) = &kid {
        refetch_once_for_unknown_kid(&resolved_uri, k)?;
    }

    let store = JWKS_STORE.lock().unwrap_or_else(|e| e.into_inner());
    let entry = store
        .as_ref()
        .and_then(|s| s.get(&resolved_uri))
        .ok_or_else(|| "JWKS cache miss (should not happen)".to_string())?;

    let verifier = match &kid {
        Some(k) => entry.cache.verifier(k)?,
        None => entry.cache.first_verifier()?,
    };

    verifier.verify_and_decode(token.as_bytes())
}

/// Same as [`verify_jwt_with_jwks`] but returns the raw claims JSON.
pub fn verify_jwt_signature(
    token: &str,
    issuer: &str,
    jwks_uri: &str,
) -> Result<serde_json::Value, String> {
    verify_jwt_with_jwks(token, issuer, jwks_uri)
}

/// Return the IdP's current EC P-256 signing keys as SEC1 uncompressed points
/// (65 B each), fetching/caching the JWKS as needed. Used for raw-ES256
/// verification (EncAuth voucher `idp_sig`), which carries no `kid` — callers
/// try each key.
pub fn idp_ec_p256_keys(issuer: &str, jwks_uri: &str) -> Result<Vec<Vec<u8>>, String> {
    let resolved_uri = resolve_jwks_uri(issuer, jwks_uri)?;
    get_or_fetch_cache(&resolved_uri)?;

    let store = JWKS_STORE.lock().unwrap_or_else(|e| e.into_inner());
    let entry = store
        .as_ref()
        .and_then(|s| s.get(&resolved_uri))
        .ok_or_else(|| "JWKS cache miss (should not happen)".to_string())?;
    let keys = entry.cache.ec_p256_keys();
    if keys.is_empty() {
        return Err("JWKS contains no EC P-256 keys".into());
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(fetched_at: u64) -> CacheEntry {
        CacheEntry {
            // A parseable set; the point is never used.
            cache: JwksCache::from_json(br#"{"keys":[{"kty":"EC","crv":"P-256","kid":"k","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}"#).unwrap(),
            fetched_at,
        }
    }

    #[test]
    fn the_cache_never_holds_more_than_its_cap() {
        let mut store = BTreeMap::new();
        for i in 0..MAX_KEY_SETS as u64 {
            store.insert(format!("https://idp-{i}/jwks"), entry(1000 + i));
        }
        evict_for(&mut store, "https://new/jwks");
        store.insert("https://new/jwks".into(), entry(5000));
        assert_eq!(store.len(), MAX_KEY_SETS);
        // The key set fetched longest ago went.
        assert!(!store.contains_key("https://idp-0/jwks"));
        // Refreshing one already held drops nothing.
        evict_for(&mut store, "https://new/jwks");
        assert_eq!(store.len(), MAX_KEY_SETS);
    }

    #[test]
    fn large_documents_and_large_key_sets_are_refused() {
        assert!(check_size("JWKS", "u", MAX_DOCUMENT_BYTES).is_ok());
        assert!(check_size("JWKS", "u", MAX_DOCUMENT_BYTES + 1).is_err());
        let set = |n: usize| format!(r#"{{"keys":[{}]}}"#, vec![r#"{"kty":"EC"}"#; n].join(","));
        assert!(check_key_count(set(MAX_KEYS_PER_SET).as_bytes()).is_ok());
        assert!(check_key_count(set(MAX_KEYS_PER_SET + 1).as_bytes()).is_err());
    }
}
