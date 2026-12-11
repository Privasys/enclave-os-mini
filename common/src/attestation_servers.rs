// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Core attestation server storage.
//!
//! Provides a centralised, thread-safe store for attestation server
//! endpoints and their optional bearer tokens.  Both the enclave core
//! (startup configuration, `SetAttestationServers` API) and module
//! crates (egress quote verification) access this store.
//!
//! ## Hashing
//!
//! The canonical form is the sorted, newline-joined URL list (tokens
//! are excluded — they are runtime secrets and must never enter the
//! Merkle tree).  The SHA-256 hash of this canonical form is exposed
//! via OID `1.3.6.1.4.1.65230.2.7` in RA-TLS certificates.

use std::sync::RwLock;
use std::string::String;
use std::vec::Vec;

use ring::digest;

use crate::protocol::AttestationServer;

// ---------------------------------------------------------------------------
//  State
// ---------------------------------------------------------------------------

struct State {
    servers: Vec<AttestationServer>,
    /// SHA-256 of the canonical URL list.  `None` when no servers are
    /// configured.
    hash: Option<[u8; 32]>,
    /// Sorted, newline-joined URL list.  `None` when empty.
    canonical: Option<Vec<u8>>,
}

impl State {
    const fn empty() -> Self {
        Self {
            servers: Vec::new(),
            hash: None,
            canonical: None,
        }
    }
}

static SERVERS: RwLock<State> = RwLock::new(State::empty());

// ---------------------------------------------------------------------------
//  Helpers
// ---------------------------------------------------------------------------

/// Compute the canonical form and SHA-256 hash from a list of servers.
fn compute(servers: &[AttestationServer]) -> (Option<Vec<u8>>, Option<[u8; 32]>) {
    if servers.is_empty() {
        return (None, None);
    }
    let mut urls: Vec<&str> = servers.iter().map(|s| s.url.as_str()).collect();
    urls.sort();
    let canonical = urls.join("\n");
    let d = digest::digest(&digest::SHA256, canonical.as_bytes());
    let mut h = [0u8; 32];
    h.copy_from_slice(d.as_ref());
    (Some(canonical.into_bytes()), Some(h))
}

// ---------------------------------------------------------------------------
//  Public API
// ---------------------------------------------------------------------------

/// Initialise the attestation server list.
///
/// Typically called once during enclave startup with the configuration
/// provided by the operator.  May be called again via the
/// [`SetAttestationServers`](crate::protocol::Request::SetAttestationServers)
/// core API.
pub fn init(servers: Vec<AttestationServer>) -> (usize, Option<[u8; 32]>) {
    set(servers)
}

/// Replace the attestation server list and return `(count, hash)`.
///
/// The hash is the SHA-256 of the canonical (sorted, newline-joined)
/// URL list.  Tokens are excluded from the hash.
pub fn set(servers: Vec<AttestationServer>) -> (usize, Option<[u8; 32]>) {
    let (canonical, hash) = compute(&servers);
    let count = servers.len();
    let mut state = SERVERS.write().unwrap();
    state.servers = servers;
    state.hash = hash;
    state.canonical = canonical;
    (count, hash)
}

/// Get a snapshot of the current attestation server URL list.
pub fn server_urls() -> Vec<String> {
    SERVERS
        .read()
        .unwrap()
        .servers
        .iter()
        .map(|s| s.url.clone())
        .collect()
}

/// Look up the bearer token for a given attestation server URL.
///
/// Returns `None` when no token has been configured for that URL.
pub fn token_for(url: &str) -> Option<String> {
    SERVERS
        .read()
        .unwrap()
        .servers
        .iter()
        .find(|s| s.url == url)
        .and_then(|s| s.token.clone())
}

/// Update the bearer token for a given server URL (in-place).
pub fn update_token(url: &str, token: String) {
    let mut state = SERVERS.write().unwrap();
    if let Some(srv) = state.servers.iter_mut().find(|s| s.url == url) {
        srv.token = Some(token);
    }
}

/// Current SHA-256 hash of the canonical URL list, or `None` if empty.
pub fn hash() -> Option<[u8; 32]> {
    SERVERS.read().unwrap().hash
}

/// Canonical (sorted, newline-joined) URL list, or `None` if empty.
pub fn canonical_form() -> Option<Vec<u8>> {
    SERVERS.read().unwrap().canonical.clone()
}

/// The attestation servers that must confirm a peer's quote on an outgoing
/// RA-TLS connection: the caller's own list when it names any, otherwise this
/// enclave's configured servers.
///
/// Never empty. Without an attestation server a quote is only parsed, so a
/// forged quote carrying the expected measurements would pass; a connection
/// that has no server to ask is refused instead.
pub fn servers_for_peer(requested: Vec<String>) -> Result<Vec<String>, String> {
    pick_servers(requested, server_urls())
}

/// [`servers_for_peer`] with this enclave's list passed in. Blank entries
/// count as absent.
pub fn pick_servers(requested: Vec<String>, own: Vec<String>) -> Result<Vec<String>, String> {
    fn named(list: Vec<String>) -> Vec<String> {
        list.into_iter().filter(|s| !s.trim().is_empty()).collect()
    }
    let requested = named(requested);
    if !requested.is_empty() {
        return Ok(requested);
    }
    let own = named(own);
    if !own.is_empty() {
        return Ok(own);
    }
    Err(String::from(
        "no attestation server to verify the peer's quote with: refusing the connection",
    ))
}

#[cfg(test)]
mod tests {
    use super::pick_servers;
    use std::string::{String, ToString};
    use std::vec;
    use std::vec::Vec;

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_callers_servers_are_used_when_it_names_any() {
        assert_eq!(pick_servers(v(&["https://a"]), v(&["https://own"])).unwrap(), v(&["https://a"]));
    }

    #[test]
    fn the_enclaves_own_servers_are_used_when_the_caller_names_none() {
        // A WASM app's RA-TLS request without servers, or a cluster peer check.
        assert_eq!(pick_servers(Vec::new(), v(&["https://own"])).unwrap(), v(&["https://own"]));
    }

    #[test]
    fn no_server_anywhere_is_refused() {
        assert!(pick_servers(Vec::new(), Vec::new()).is_err());
    }

    #[test]
    fn blank_entries_count_as_absent() {
        // A directory record with an empty attestation server.
        assert!(pick_servers(v(&[""]), Vec::new()).is_err());
        assert!(pick_servers(v(&["  "]), v(&[""])).is_err());
        assert_eq!(pick_servers(v(&[""]), v(&["https://own"])).unwrap(), v(&["https://own"]));
        assert_eq!(pick_servers(vec![String::new(), "https://a".to_string()], Vec::new()).unwrap(), v(&["https://a"]));
    }
}
