// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Per-app certificate store with SNI-based resolution.
//!
//! Each registered app gets its own leaf X.509 certificate (signed by
//! the Enclave CA) containing:
//! - A per-app config Merkle root OID
//! - Any OID-flagged config entries as direct extensions
//! - An SGX quote (proving the enclave is genuine)
//!
//! Incoming TLS connections are routed to the correct certificate via
//! the SNI hostname in the ClientHello.
//!
//! ## Lifecycle
//!
//! 1. **Init** — [`init_cert_store()`] is called from `finalize_and_run()`
//!    after all modules are registered. Initial app identities are
//!    collected and registered.
//! 2. **Runtime** — Modules call [`cert_store().register()`] and
//!    [`cert_store().unregister()`] when apps are dynamically loaded
//!    or unloaded (e.g. WASM apps).
//! 3. **Connection** — The RA-TLS server calls [`cert_store().resolve()`]
//!    with the SNI hostname to get per-app certificate data for cert
//!    generation.

use std::collections::BTreeMap;
use std::string::String;
use std::sync::{Arc, OnceLock, RwLock};
use std::sync::atomic::{AtomicU64, Ordering};
use std::vec::Vec;

use ring::digest;

use enclave_os_common::modules::{AppIdentity, ConfigEntry};
use crate::ratls::attestation::CaContext;

// ---------------------------------------------------------------------------
//  Global accessor
// ---------------------------------------------------------------------------

static CERT_STORE: OnceLock<CertStore> = OnceLock::new();

/// Get the global cert store.
///
/// # Panics
///
/// Panics if called before [`init_cert_store()`].
pub fn cert_store() -> &'static CertStore {
    CERT_STORE.get().expect("CertStore not initialised")
}

/// Initialise the global cert store. Called once from `finalize_and_run()`.
pub fn init_cert_store(store: CertStore) {
    let _ = CERT_STORE.set(store);
}

// ---------------------------------------------------------------------------
//  Per-app certificate data (snapshot for cert generation)
// ---------------------------------------------------------------------------

/// Snapshot of a registered app's certificate data.
///
/// Cloned from the store when the RA-TLS server needs to generate
/// a certificate for an incoming connection.
#[derive(Clone)]
pub struct AppCertData {
    /// SNI hostname (used as Subject CN in the leaf certificate).
    pub hostname: String,
    /// Per-app config Merkle root (32-byte SHA-256).
    pub merkle_root: [u8; 32],
    /// Direct OID extensions extracted from config entries.
    ///
    /// Each tuple is `(OID arc sequence, raw value bytes)`.
    pub oid_extensions: Vec<(&'static [u64], Vec<u8>)>,
}

// ---------------------------------------------------------------------------
//  Registered app (internal)
// ---------------------------------------------------------------------------

/// A registered app with pre-computed Merkle tree data.
struct RegisteredApp {
    /// Per-app Merkle root.
    merkle_root: [u8; 32],
    /// Direct OID extensions from config entries.
    oid_extensions: Vec<(&'static [u64], Vec<u8>)>,
    /// Leaf manifest entries `(key, hash)` for auditing.
    #[allow(dead_code)]
    manifest: Vec<(String, [u8; 32])>,
}

// ---------------------------------------------------------------------------
//  CertStore
// ---------------------------------------------------------------------------

/// SNI-based certificate store for per-app RA-TLS certificates.
///
/// Thread-safe: uses an `RwLock` internally so that the RA-TLS server
/// can read while modules concurrently register/unregister apps.
pub struct CertStore {
    /// CA context for signing app leaf certificates.
    ca: Arc<CaContext>,
    /// Hostname → registered app data.
    inner: RwLock<BTreeMap<String, RegisteredApp>>,
    /// Direct adopter hostname → the registered hostname it serves. A
    /// direct name resolves to its app's data, with the adopter name as the
    /// certificate name, so a client asking for RA-TLS on it gets the app's
    /// full attested leaf.
    aliases: RwLock<BTreeMap<String, String>>,
    /// Registered hostname → extensions the runtime stamps beyond the app's
    /// own config (the direct domain keys, OID 7.4). Runtime-owned: an app
    /// cannot write them.
    runtime_extensions: RwLock<BTreeMap<String, Vec<(&'static [u64], Vec<u8>)>>>,
    /// Monotonically increasing generation counter.  Bumped on every
    /// `register()` / `unregister()` so that consumers (IngressServer
    /// cert cache) can detect stale entries.
    generation: AtomicU64,
}

impl CertStore {
    /// Create a new cert store with the given CA context.
    pub fn new(ca: Arc<CaContext>) -> Self {
        Self {
            ca,
            inner: RwLock::new(BTreeMap::new()),
            aliases: RwLock::new(BTreeMap::new()),
            runtime_extensions: RwLock::new(BTreeMap::new()),
            generation: AtomicU64::new(0),
        }
    }

    /// Current generation counter.  Changes whenever an app is
    /// registered or unregistered.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Get the CA context (for cert generation).
    pub fn ca(&self) -> &Arc<CaContext> {
        &self.ca
    }

    /// Register an app identity.
    ///
    /// Computes the per-app Merkle tree from the identity's config
    /// entries and stores the result. If an app with the same hostname
    /// is already registered, it is replaced.
    pub fn register(&self, identity: AppIdentity) {
        let registered = Self::compute_app(&identity.config);
        if let Ok(mut inner) = self.inner.write() {
            inner.insert(identity.hostname, registered);
        }
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// Unregister an app by SNI hostname.
    ///
    /// Returns `true` if the app was found and removed.
    pub fn unregister(&self, hostname: &str) -> bool {
        let removed = if let Ok(mut inner) = self.inner.write() {
            inner.remove(hostname).is_some()
        } else {
            false
        };
        if removed {
            self.generation.fetch_add(1, Ordering::Release);
        }
        removed
    }

    /// Resolve an app by SNI hostname.
    ///
    /// Returns a cloned snapshot of the app's certificate data, or
    /// `None` if no app is registered for this hostname.
    pub fn resolve(&self, hostname: &str) -> Option<AppCertData> {
        let canonical = self.canonical_hostname(hostname)?;
        let inner = self.inner.read().ok()?;
        let app = inner.get(&canonical)?;
        let mut oid_extensions = app.oid_extensions.clone();
        if let Some(extra) = self.runtime_extensions.read().ok().and_then(|r| r.get(&canonical).cloned()) {
            oid_extensions.extend(extra);
        }
        Some(AppCertData {
            hostname: hostname.to_string(),
            merkle_root: app.merkle_root,
            oid_extensions,
        })
    }

    /// The registered hostname `hostname` reaches: itself or the app a direct
    /// alias serves. Names compare case-insensitively (an incoming name is
    /// already lowercased, a registered one may not be). `None` when no app
    /// is registered for it.
    pub fn canonical_hostname(&self, hostname: &str) -> Option<String> {
        // A registered hostname is always itself: an alias never redirects
        // another app's platform name (security sweep 2026-12-01).
        if let Ok(inner) = self.inner.read() {
            if let Some(k) = inner.keys().find(|k| k.eq_ignore_ascii_case(hostname)) {
                return Some(k.clone());
            }
        }
        let aliased = self.aliases.read().ok().and_then(|a| {
            a.get(hostname).cloned().or_else(|| {
                a.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(hostname))
                    .map(|(_, v)| v.clone())
            })
        });
        let name = aliased.unwrap_or_else(|| hostname.to_string());
        let inner = self.inner.read().ok()?;
        if inner.contains_key(&name) {
            return Some(name);
        }
        inner.keys().find(|k| k.eq_ignore_ascii_case(&name)).cloned()
    }

    /// Sets the direct adopter hostnames served by the app registered as
    /// `canonical`, replacing its previous ones.
    pub fn set_aliases(&self, canonical: &str, aliases: &[String]) {
        let registered: Vec<String> = self
            .inner
            .read()
            .map(|inner| inner.keys().map(|k| k.to_ascii_lowercase()).collect())
            .unwrap_or_default();
        if let Ok(mut a) = self.aliases.write() {
            a.retain(|_, c| c != canonical);
            for alias in aliases {
                // Never a registered hostname, never another app's alias
                // (security sweep 2026-12-01).
                let lower = alias.to_ascii_lowercase();
                let taken = registered.contains(&lower)
                    || a.iter().any(|(k, c)| k.eq_ignore_ascii_case(alias) && c != canonical);
                if !taken {
                    a.insert(alias.clone(), canonical.to_string());
                }
            }
        }
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// Sets (or with `None` removes) a runtime-owned extension on the leaves
    /// of the app registered as `canonical` and of its aliases.
    pub fn set_runtime_extension(&self, canonical: &str, oid: &'static [u64], value: Option<Vec<u8>>) {
        if let Ok(mut r) = self.runtime_extensions.write() {
            let exts = r.entry(canonical.to_string()).or_default();
            exts.retain(|(o, _)| *o != oid);
            if let Some(v) = value {
                exts.push((oid, v));
            }
            if exts.is_empty() {
                r.remove(canonical);
            }
        }
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// List all registered hostnames.
    pub fn hostnames(&self) -> Vec<String> {
        self.inner
            .read()
            .map(|inner| inner.keys().cloned().collect())
            .unwrap_or_default()
    }

    // ---- Internal helpers -----------------------------------------------

    /// Compute per-app Merkle root + OID extensions from config entries.
    ///
    /// Merkle root = `SHA-256( SHA-256(e0.value) || SHA-256(e1.value) || … )`
    fn compute_app(config: &[ConfigEntry]) -> RegisteredApp {
        let mut leaf_hashes = Vec::with_capacity(config.len());
        let mut manifest = Vec::with_capacity(config.len());
        let mut oid_extensions = Vec::new();

        for entry in config {
            let d = digest::digest(&digest::SHA256, &entry.value);
            let mut h = [0u8; 32];
            h.copy_from_slice(d.as_ref());

            manifest.push((entry.key.clone(), h));
            leaf_hashes.push(h);

            if let Some(oid) = entry.oid {
                oid_extensions.push((oid, entry.value.clone()));
            }
        }

        // Concatenate leaf hashes and compute root
        let merkle_root = if leaf_hashes.is_empty() {
            [0u8; 32]
        } else {
            let mut preimage = Vec::with_capacity(leaf_hashes.len() * 32);
            for h in &leaf_hashes {
                preimage.extend_from_slice(h);
            }
            let d = digest::digest(&digest::SHA256, &preimage);
            let mut root = [0u8; 32];
            root.copy_from_slice(d.as_ref());
            root
        };

        RegisteredApp {
            merkle_root,
            oid_extensions,
            manifest,
        }
    }
}
