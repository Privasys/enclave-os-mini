// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! What ties a sealed session to one app: the app's own session identity key
//! (`enc_pub`), its workload digest, and the routes the session may use.
//!
//! ```text
//! root = HKDF(runtime master key, "privasys-session/identity/v1", "root")
//! d    = HKDF(root, "privasys-session/identity/v1", "app-id" || app id || n)
//! ```
//!
//! `d` is the P-256 private scalar and `n` a byte that only moves past 0 when
//! the output is not a valid scalar. The master key is sealed to MRENCLAVE, so
//! an app keeps its key across restarts and reloads on one build, and gets a
//! new one on another build: a user approves a new runtime again
//! (crypto-contract §8.7).
//!
//! Pure (ring only), so `tests/relay-limits-unit` runs it on the host.

use ring::{digest, hmac};
use std::string::String;
use std::vec::Vec;

const IDENTITY_INFO: &[u8] = b"privasys-session/identity/v1";

/// Order of the P-256 group, big-endian.
const P256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// The app a session belongs to. Two loads of an app are the same one only
/// when all three fields are equal, so a session ends when its name passes to
/// another app and when the app's code changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionApp {
    /// The name the app is dispatched by.
    pub name: String,
    /// Platform app id (OID 4.1), when the app was loaded with one.
    pub app_id: Option<[u8; 16]>,
    /// Code digest (OID 4.2).
    pub code_hash: [u8; 32],
}

/// The root every app's identity key is derived from.
pub fn identity_root(master: &[u8; 32]) -> [u8; 32] {
    hkdf32(master, b"root")
}

/// The P-256 private scalar (big-endian) of `app`'s identity key under `root`.
///
/// An app with an app id is identified by it alone, so a code change keeps the
/// key and the workload digest refuses the old approval. One without is
/// identified by its name and code.
pub fn identity_scalar(root: &[u8; 32], app: &SessionApp) -> [u8; 32] {
    let mut info = Vec::new();
    match &app.app_id {
        Some(id) => {
            info.extend_from_slice(b"app-id");
            info.extend_from_slice(id);
        }
        None => {
            info.extend_from_slice(b"no-app-id");
            info.extend_from_slice(&app.code_hash);
            info.extend_from_slice(app.name.as_bytes());
        }
    }
    info.push(0);
    loop {
        let d = hkdf32(root, &info);
        if d != [0u8; 32] && d < P256_ORDER {
            return d;
        }
        // About one output in 2^32 is refused: this never runs out of bytes.
        if let Some(n) = info.last_mut() {
            *n = n.wrapping_add(1);
        }
    }
}

/// The workload digest the wallet signs into a voucher (its field 4), from the
/// values this runtime stamps in the app's certificate: config root (OID 5.1),
/// code digest (4.2) and key source (6.1). The canonical form is that of the
/// wallet's `workloadDigestHash` and of Go's `WorkloadDigest`; this runtime
/// stamps no image reference, and an empty value is left out.
///
/// `None` when the app has no config root, so a voucher for it is refused.
pub fn workload_digest(
    config_root: &[u8; 32],
    code_hash: &[u8; 32],
    key_source: &str,
) -> Option<[u8; 32]> {
    if *config_root == [0u8; 32] {
        return None;
    }
    // Keys in ascending order.
    let mut s = String::from("workload_code_hash=");
    push_hex(&mut s, code_hash);
    s.push_str("\nworkload_config_merkle_root=");
    push_hex(&mut s, config_root);
    if !key_source.is_empty() {
        s.push_str("\nworkload_key_source=");
        s.push_str(key_source);
    }
    let d = digest::digest(&digest::SHA256, s.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    Some(out)
}

/// Whether a sealed request for `path` stays inside the app named `app`.
///
/// `/rpc/<app>/…` must name it. The MCP and FIDO2 routes name no app: the
/// server takes the session's. Every other route belongs to the runtime or
/// names its app in the body, and has no place on an app's session.
pub fn path_in_app(path: &str, app: &str) -> bool {
    if let Some(rest) = path.strip_prefix("/rpc/") {
        return matches!(rest.split_once('/'), Some((name, _)) if name == app);
    }
    path == "/api/v1/mcp/tools"
        || path.starts_with("/api/v1/mcp/tools/")
        || path.starts_with("/fido2/")
}

/// HKDF-SHA256 (RFC 5869) with the label as salt, one 32-byte block.
fn hkdf32(ikm: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let prk = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, IDENTITY_INFO), ikm);
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk.as_ref());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(info);
    ctx.update(&[0x01]);
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

fn push_hex(s: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0F) as usize] as char);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str, id: Option<u8>, code: u8) -> SessionApp {
        SessionApp {
            name: name.into(),
            app_id: id.map(|b| [b; 16]),
            code_hash: [code; 32],
        }
    }

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::new();
        push_hex(&mut s, bytes);
        s
    }

    #[test]
    fn each_app_has_its_own_stable_key() {
        let root = identity_root(&[0x42; 32]);
        let a = identity_scalar(&root, &app("a", Some(1), 7));
        assert_eq!(a, identity_scalar(&root, &app("a", Some(1), 7)));
        // The app id alone names it: a new version and a new name keep the key.
        assert_eq!(a, identity_scalar(&root, &app("renamed", Some(1), 8)));
        // The same name with another app id does not.
        assert_ne!(a, identity_scalar(&root, &app("a", Some(2), 7)));
        // Another build has another master key.
        assert_ne!(a, identity_scalar(&identity_root(&[0x43; 32]), &app("a", Some(1), 7)));
        assert!(a < P256_ORDER && a != [0u8; 32]);
    }

    #[test]
    fn an_app_without_an_id_is_its_name_and_code() {
        let root = identity_root(&[0x42; 32]);
        let a = identity_scalar(&root, &app("a", None, 7));
        assert_ne!(a, identity_scalar(&root, &app("b", None, 7)));
        assert_ne!(a, identity_scalar(&root, &app("a", None, 8)));
        assert_ne!(a, identity_scalar(&root, &app("a", Some(7), 7)));
    }

    /// The derivation is fixed: changing it makes every user of every app
    /// approve again. Expected value computed with Python's hmac.
    #[test]
    fn identity_scalar_kat() {
        let root = identity_root(&[0x42; 32]);
        assert_eq!(hex(&root), "a52c79e6c71284e9bd2b8cda9d214aabca78b9ad33449f1edfc656e667ab1c05");
        assert_eq!(hex(&identity_scalar(&root, &app("a", Some(1), 7))), "37eb4aa5e33472b1c35efdc98adf7ccc06d5cdb7a3ce6af199f3553175c215c5");
    }

    /// Expected values computed with Python's hashlib over the canonical text.
    #[test]
    fn workload_digest_kat() {
        let with = workload_digest(&[0x11; 32], &[0x22; 32], "generated").unwrap();
        assert_eq!(hex(&with), "59974accb04c222361bb6a46cb80826fb334276652607180e5bd53e3d267235e");
        let without = workload_digest(&[0x11; 32], &[0x22; 32], "").unwrap();
        assert_eq!(hex(&without), "00083dc563c1bf6182a161e150e9f85eb906faba975bfe572fc4d00784dd5199");
        assert_eq!(workload_digest(&[0; 32], &[0x22; 32], "generated"), None);
    }

    #[test]
    fn a_session_stays_in_its_app() {
        for ok in [
            "/rpc/a/run",
            "/rpc/a/schema",
            "/api/v1/mcp/tools",
            "/api/v1/mcp/tools/run",
            "/fido2/register/begin?session_id=x",
        ] {
            assert!(path_in_app(ok, "a"), "{ok}");
        }
        for refused in [
            "/rpc/b/run",
            "/rpc/A/run",
            "/rpc/a",
            "/rpc//run",
            "/rpc/a%2Fb/run",
            "/rpc/b/a/run",
            "/api/v1/mcp/toolsx",
            "/data",
            "/shutdown",
            "/attestation-servers",
            "/clock/config",
            "/api/v1/apps/a/policy",
            "/metrics",
            "",
        ] {
            assert!(!path_in_app(refused, "a"), "{refused}");
        }
    }
}
