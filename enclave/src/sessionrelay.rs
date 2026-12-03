// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Browser→enclave session relay.
//!
//! Wire format:
//!
//! * P-256 ECDH + HKDF-SHA256 (salt=session_id, info="privasys-session/v1", L=32)
//!   to derive a 32-byte AES-GCM key per session.
//! * AES-256-GCM with 12-byte nonces composed of a 4-byte direction prefix
//!   (HKDF info "privasys-dir/c2s" or "privasys-dir/s2c") + an 8-byte
//!   big-endian counter.
//! * AD = `method || ":" || path || ":" || session_id` (UTF-8).
//! * Body envelope = canonical CBOR `{v:1, ctr:u64, ct:bytes}` (3-key map).
//! * Outer headers: `Content-Type: application/privasys-sealed+cbor` and
//!   `Authorization: PrivasysSession <session_id>`.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, Ordering};
use std::string::String;
use std::sync::{Mutex, OnceLock};
use std::vec::Vec;

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hmac;
use ring::rand::SystemRandom;
use sgx_crypto::ecc::{EcKeyPair, EcPrivateKey};

use crate::session_identity::{self, IdentityOf, SessionApp};

extern crate alloc;

/// Outer Content-Type marker for sealed CBOR payloads.
pub const SEALED_CONTENT_TYPE: &str = "application/privasys-sealed+cbor";

/// HKDF info string for the per-session AEAD key.
const KEY_INFO: &[u8] = b"privasys-session/v1";
/// HKDF info strings for direction-specific 4-byte nonce prefixes.
const C2S_INFO: &[u8] = b"privasys-dir/c2s";
const S2C_INFO: &[u8] = b"privasys-dir/s2c";

/// Sliding inactivity window in seconds: every successfully
/// authenticated sealed request extends the session by this much.
/// Aligned with the IdP's 15-minute access-token cadence; idle sessions
/// are swept and re-established via EncAuth silent rebind (wallet
/// ceremony until the mini EncAuth verifier ships).
const SESSION_TTL_SECS: u64 = 900;

#[derive(Debug)]
pub enum SessionError {
    InvalidPubKey,
    Crypto,
    UnknownSession,
    Replay,
    BadEnvelope,
    /// The session table is at its cap (`relay_limits::MAX_SESSIONS`).
    Full,
    Internal,
}

impl SessionError {
    pub fn http_status(&self) -> u16 {
        match self {
            SessionError::UnknownSession => 401,
            SessionError::Replay
            | SessionError::BadEnvelope
            | SessionError::InvalidPubKey => 400,
            SessionError::Full => 503,
            SessionError::Crypto | SessionError::Internal => 500,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionError::InvalidPubKey => "invalid sdk_pub",
            SessionError::Crypto => "crypto failure",
            SessionError::UnknownSession => "unknown session",
            SessionError::Replay => "counter replay",
            SessionError::BadEnvelope => "bad sealed envelope",
            SessionError::Full => "too many sessions",
            SessionError::Internal => "internal error",
        }
    }
}

#[derive(Debug)]
struct SessionEntry {
    /// The app the session was bootstrapped for; every request must be for it.
    app: SessionApp,
    aead_key: [u8; 32],
    c2s_prefix: [u8; 4],
    s2c_prefix: [u8; 4],
    /// Highest c2s counter we have seen (monotonic replay defence).
    c2s_last_seen: i64,
    /// Next s2c counter to use.
    s2c_next: u64,
    expires_at: u64,
}

static SESSIONS: Mutex<Option<BTreeMap<String, SessionEntry>>> = Mutex::new(None);
static LAST_SWEEP: AtomicU64 = AtomicU64::new(0);
/// Last sweep forced by a full table (see `relay_limits::make_room`).
static LAST_FULL_SWEEP: AtomicU64 = AtomicU64::new(0);

/// Root of the identity keys of apps with an app id and a workload digest, from
/// the MRENCLAVE-sealed master key ([`session_identity::identity_root`]).
static SEALED_ROOT: OnceLock<[u8; 32]> = OnceLock::new();
/// Root of the identity keys of all other apps: random, for the life of the
/// enclave process.
static PROCESS_ROOT: OnceLock<[u8; 32]> = OnceLock::new();

/// Install the sealed root. Called once during enclave initialisation.
pub fn install_identity_root(root: [u8; 32]) {
    let _ = SEALED_ROOT.set(root);
}

fn process_root() -> Result<[u8; 32], SessionError> {
    use ring::rand::SecureRandom;
    if let Some(root) = PROCESS_ROOT.get() {
        return Ok(*root);
    }
    let mut root = [0u8; 32];
    SystemRandom::new().fill(&mut root).map_err(|_| SessionError::Crypto)?;
    Ok(*PROCESS_ROOT.get_or_init(|| root))
}

/// The session identity key of one app (crypto-contract §8.7). EncAuth
/// vouchers pin its public half (`enc_pub`), so a voucher for one app cannot
/// open a session for another app of this enclave.
pub struct Identity {
    keypair: EcKeyPair,
    /// Public key, SEC1 uncompressed (65 B, big-endian).
    pub pub_sec1: [u8; 65],
}

/// The identity key of `app`, whose workload digest is `digest`. Derived on
/// every call: there is nothing to keep or to drop when an app is unloaded.
pub fn identity_for(app: &SessionApp, digest: Option<&[u8; 32]>) -> Result<Identity, SessionError> {
    let (root, of) = match (&app.app_id, digest, SEALED_ROOT.get()) {
        (Some(app_id), Some(digest), Some(root)) => (*root, IdentityOf::Attested { app_id, digest }),
        _ => (process_root()?, IdentityOf::Process(app)),
    };
    // SGX private scalars are little-endian.
    let mut scalar = session_identity::identity_scalar(&root, &of);
    scalar.reverse();
    let private = EcPrivateKey::from(&scalar);
    scalar.fill(0);
    let public = private.export_public_key().map_err(|_| SessionError::Crypto)?;
    Ok(Identity {
        keypair: EcKeyPair::from((private, public)),
        pub_sec1: crate::encauth::ec256_pubkey_to_sec1(&public.public_key()),
    })
}

fn with_table<R>(f: impl FnOnce(&mut BTreeMap<String, SessionEntry>) -> R) -> R {
    let mut guard = SESSIONS.lock().expect("sessions mutex poisoned");
    if guard.is_none() {
        *guard = Some(BTreeMap::new());
    }
    f(guard.as_mut().unwrap())
}

fn sweep_expired(now: u64) {
    let last = LAST_SWEEP.load(Ordering::Relaxed);
    if now < last + 60 {
        return;
    }
    LAST_SWEEP.store(now, Ordering::Relaxed);
    with_table(|t| t.retain(|_, e| e.expires_at > now));
}

// ── HKDF-SHA256 (extract + expand) ───────────────────────────────────

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let tag = hmac::sign(&key, ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hkdf_expand(prk: &[u8; 32], info: &[u8], len: usize) -> Vec<u8> {
    // Single-block expansion is enough for our 32-byte keys / 4-byte prefixes.
    assert!(len <= 32, "hkdf_expand: only single-block (≤32B) supported");
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(info);
    ctx.update(&[0x01u8]);
    let tag = ctx.sign();
    tag.as_ref()[..len].to_vec()
}

// ── Bootstrap ───────────────────────────────────────────────────────

/// Result of a successful bootstrap call: fresh session + serialised pubkey
/// to return to the SDK.
pub struct Bootstrap {
    pub session_id: String,
    /// Server P-256 SEC1 uncompressed pubkey (65 bytes).
    pub enc_pub: Vec<u8>,
    pub expires_at: u64,
}

/// Derive a fresh session key from `sdk_pub` (SEC1 uncompressed, 65
/// bytes) against `identity`, the identity key of `app`, and store it in the
/// table, bound to `app`.
pub fn bootstrap(
    sdk_pub: &[u8],
    app: &SessionApp,
    identity: &Identity,
    now: u64,
) -> Result<Bootstrap, SessionError> {
    if sdk_pub.len() != 65 || sdk_pub[0] != 0x04 {
        return Err(SessionError::InvalidPubKey);
    }

    let rng = SystemRandom::new();

    // Static identity ECDH via sgx_tcrypto / IPP
    // (`sgx_ecc256_compute_shared_dhkey`): one key serves every bootstrap of
    // an app so EncAuth vouchers can pin `enc_pub`. IPP validates the peer
    // point during the computation.
    let peer = crate::encauth::sec1_to_ec256_pubkey(sdk_pub)
        .ok_or(SessionError::InvalidPubKey)?;
    let share = identity
        .keypair
        .shared_key(&peer)
        .map_err(|_| SessionError::InvalidPubKey)?;
    // sgx_ec256_dh_shared_t is little-endian; the HKDF IKM is the
    // big-endian X coordinate (NIST SP 800-56A / RFC 5903), matching
    // Go crypto/ecdh, WebCrypto deriveBits, and ring.
    let mut shared = share.shared_key().s.to_vec();
    shared.reverse();

    // Generate 16 random bytes; session_id is the base64url (no-padding)
    // encoding of those bytes. The HKDF salt MUST be the raw 16 bytes,
    // not the encoded string — matches the canonical contract shared
    // with the Go reference (`enclave-os-virtual/internal/sessionrelay`)
    // and the SDK (`auth/sdk/src/enclave-session.ts`, which decodes
    // `sessionId` via base64url before salting).
    let mut sid_bytes = [0u8; 16];
    use ring::rand::SecureRandom;
    rng.fill(&mut sid_bytes).map_err(|_| SessionError::Crypto)?;
    let session_id = b64url_encode(&sid_bytes);

    // HKDF: salt = raw session_id bytes (16 B), ikm = shared_secret.
    let prk = hkdf_extract(&sid_bytes, &shared);
    let key_bytes = hkdf_expand(&prk, KEY_INFO, 32);
    let mut aead_key = [0u8; 32];
    aead_key.copy_from_slice(&key_bytes);

    let c2s = hkdf_expand(&prk, C2S_INFO, 4);
    let s2c = hkdf_expand(&prk, S2C_INFO, 4);
    let mut c2s_prefix = [0u8; 4];
    let mut s2c_prefix = [0u8; 4];
    c2s_prefix.copy_from_slice(&c2s);
    s2c_prefix.copy_from_slice(&s2c);

    let expires_at = now.saturating_add(SESSION_TTL_SECS);

    sweep_expired(now);
    with_table(|t| {
        let mut last = LAST_FULL_SWEEP.load(Ordering::Relaxed);
        let room = crate::relay_limits::make_room(
            t,
            crate::relay_limits::MAX_SESSIONS,
            now,
            &mut last,
            |e| e.expires_at <= now,
        );
        LAST_FULL_SWEEP.store(last, Ordering::Relaxed);
        if !room {
            return Err(SessionError::Full);
        }
        t.insert(
            session_id.clone(),
            SessionEntry {
                app: app.clone(),
                aead_key,
                c2s_prefix,
                s2c_prefix,
                c2s_last_seen: -1,
                s2c_next: 0,
                expires_at,
            },
        );
        Ok(())
    })?;

    Ok(Bootstrap {
        session_id,
        enc_pub: identity.pub_sec1.to_vec(),
        expires_at,
    })
}

// ── Sealed envelope decode/encode ───────────────────────────────────

/// Decode a sealed CBOR envelope (`{v:1, ctr:u64, ct:bytes}`).
fn cbor_decode_envelope(buf: &[u8]) -> Result<(u64, Vec<u8>), SessionError> {
    crate::sealed_envelope::decode(buf).ok_or(SessionError::BadEnvelope)
}

/// Encode `{v:1, ctr, ct}` in canonical CBOR (matches the SDK encoder).
fn cbor_encode_envelope(ctr: u64, ct: &[u8]) -> Vec<u8> {
    crate::sealed_envelope::encode(ctr, ct)
}

// ── Open / seal ─────────────────────────────────────────────────────

/// Decrypt a sealed request body. Returns the plaintext.
///
/// `method` and `path` are taken from the OUTER (cleartext) HTTP request, and
/// `app` is the app its host names now. A session of another app, or of other
/// code under the same name, is answered as an unknown one.
pub fn open_request(
    session_id: &str,
    app: &SessionApp,
    method: &str,
    path: &str,
    sealed_body: &[u8],
    now: u64,
) -> Result<Vec<u8>, SessionError> {
    sweep_expired(now);
    let (ctr, ct) = cbor_decode_envelope(sealed_body)?;

    with_table(|t| {
        let entry = t.get_mut(session_id).ok_or(SessionError::UnknownSession)?;
        if entry.expires_at <= now {
            t.remove(session_id);
            return Err(SessionError::UnknownSession);
        }
        if entry.app != *app {
            return Err(SessionError::UnknownSession);
        }
        if (ctr as i64) <= entry.c2s_last_seen {
            return Err(SessionError::Replay);
        }

        let unbound = UnboundKey::new(&AES_256_GCM, &entry.aead_key)
            .map_err(|_| SessionError::Crypto)?;
        let key = LessSafeKey::new(unbound);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&entry.c2s_prefix);
        nonce_bytes[4..].copy_from_slice(&ctr.to_be_bytes());
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let ad = format!("{}:{}:{}", method, path, session_id);
        let mut buf = ct;
        let pt = key
            .open_in_place(nonce, Aad::from(ad.as_bytes()), &mut buf)
            .map_err(|_| SessionError::Crypto)?;
        let pt_vec = pt.to_vec();
        entry.c2s_last_seen = ctr as i64;
        // Sliding inactivity TTL: an authenticated, non-replayed request
        // keeps the session alive. Touched only after AEAD open + counter
        // accept so replays cannot extend a session's life.
        entry.expires_at = now.saturating_add(SESSION_TTL_SECS);
        Ok(pt_vec)
    })
}

/// Seal a response body for `session_id`.
///
/// AD = `method:path:session_id` from the OUTER cleartext request that
/// triggered the response.
pub fn seal_response(
    session_id: &str,
    method: &str,
    path: &str,
    plaintext: &[u8],
    now: u64,
) -> Result<Vec<u8>, SessionError> {
    with_table(|t| {
        let entry = t.get_mut(session_id).ok_or(SessionError::UnknownSession)?;
        if entry.expires_at <= now {
            t.remove(session_id);
            return Err(SessionError::UnknownSession);
        }
        let ctr = entry.s2c_next;
        entry.s2c_next = entry.s2c_next.checked_add(1).ok_or(SessionError::Internal)?;

        let unbound = UnboundKey::new(&AES_256_GCM, &entry.aead_key)
            .map_err(|_| SessionError::Crypto)?;
        let key = LessSafeKey::new(unbound);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&entry.s2c_prefix);
        nonce_bytes[4..].copy_from_slice(&ctr.to_be_bytes());
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let ad = format!("{}:{}:{}", method, path, session_id);
        let mut buf = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(ad.as_bytes()), &mut buf)
            .map_err(|_| SessionError::Crypto)?;
        Ok(cbor_encode_envelope(ctr, &buf))
    })
}

// ── Helpers ─────────────────────────────────────────────────────────

/// Decode standard-or-URL-safe base64 (with or without padding).
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    let mut buf: Vec<u8> = Vec::with_capacity(s.len());
    for c in s.chars() {
        match c {
            'A'..='Z' => buf.push((c as u8) - b'A'),
            'a'..='z' => buf.push((c as u8) - b'a' + 26),
            '0'..='9' => buf.push((c as u8) - b'0' + 52),
            '+' | '-' => buf.push(62),
            '/' | '_' => buf.push(63),
            '=' | '\r' | '\n' | ' ' | '\t' => {}
            _ => return None,
        }
    }
    let mut out = Vec::with_capacity(buf.len() * 3 / 4);
    let mut i = 0;
    while i + 4 <= buf.len() {
        out.push((buf[i] << 2) | (buf[i + 1] >> 4));
        out.push(((buf[i + 1] & 0x0F) << 4) | (buf[i + 2] >> 2));
        out.push(((buf[i + 2] & 0x03) << 6) | buf[i + 3]);
        i += 4;
    }
    let rem = buf.len() - i;
    if rem == 2 {
        out.push((buf[i] << 2) | (buf[i + 1] >> 4));
    } else if rem == 3 {
        out.push((buf[i] << 2) | (buf[i + 1] >> 4));
        out.push(((buf[i + 1] & 0x0F) << 4) | (buf[i + 2] >> 2));
    } else if rem != 0 {
        return None;
    }
    Some(out)
}

/// Encode bytes as URL-safe base64 without padding.
pub fn b64url_encode(bytes: &[u8]) -> String {
    const ALPHA: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4 + 2) / 3);
    let chunks = bytes.chunks_exact(3);
    let rem = chunks.remainder();
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(ALPHA[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHA[((n >> 12) & 0x3F) as usize] as char);
        out.push(ALPHA[((n >> 6) & 0x3F) as usize] as char);
        out.push(ALPHA[(n & 0x3F) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(ALPHA[((n >> 18) & 0x3F) as usize] as char);
            out.push(ALPHA[((n >> 12) & 0x3F) as usize] as char);
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(ALPHA[((n >> 18) & 0x3F) as usize] as char);
            out.push(ALPHA[((n >> 12) & 0x3F) as usize] as char);
            out.push(ALPHA[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

/// True if a session id is currently registered and not expired.
pub fn is_known_session(session_id: &str, now: u64) -> bool {
    with_table(|t| {
        match t.get(session_id) {
            Some(e) if e.expires_at > now => true,
            _ => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    // ── Cross-implementation KATs (crypto-contract §9) ──────────────
    //
    // Pinned from the Go reference
    // (enclave-os-virtual/internal/sessionrelay/kats_test.go); also
    // verified executable against TS/WebCrypto (auth/sdk/scripts/kat.mjs).
    // Changing any constant is a wire-format break.

    const KAT_SHARED_X_HEX: &str =
        "c8ea8e6c84d602681a335ae3a8d18d850709405564daf0cf88dbfc5b91fe4603";
    const KAT_SID_RAW_HEX: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
    const KAT_AEAD_KEY_HEX: &str =
        "175873bdd2a8c941c0cb5a4dbcd896a016976103df5c3b695ae8581d431e74b2";
    const KAT_C2S_PREFIX_HEX: &str = "d7e246d2";
    const KAT_S2C_PREFIX_HEX: &str = "803a6769";
    const KAT_REQUEST_PT: &[u8] = br#"{"kat":"privasys-session-relay"}"#;
    const KAT_RESPONSE_PT: &[u8] = br#"{"ok":true}"#;
    const KAT_PATH: &str = "/v1/chat/completions";
    const KAT_REQUEST_ENV_HEX: &str =
        "a361760163637472006263745830f6868ef8c27ae5260300135329bbbb941825c36ec5b29143df5110e64cc42a98a26521ac449d50153594ffcfd35f7f92";
    const KAT_RESPONSE_ENV_HEX: &str =
        "a36176016363747200626374581b27445f008c6ee1a871bff6df237343c1fde2cec805bc23ca31c59c";

    #[test]
    fn hkdf_kats() {
        let shared = hex_to_bytes(KAT_SHARED_X_HEX);
        let sid_raw = hex_to_bytes(KAT_SID_RAW_HEX);
        let prk = hkdf_extract(&sid_raw, &shared);
        assert_eq!(hkdf_expand(&prk, KEY_INFO, 32), hex_to_bytes(KAT_AEAD_KEY_HEX));
        assert_eq!(hkdf_expand(&prk, C2S_INFO, 4), hex_to_bytes(KAT_C2S_PREFIX_HEX));
        assert_eq!(hkdf_expand(&prk, S2C_INFO, 4), hex_to_bytes(KAT_S2C_PREFIX_HEX));
    }

    /// Needs IPP, so it runs only under the SGX test harness: the public key
    /// belongs to the derived scalar, and two apps have two keys.
    #[test]
    fn identity_is_per_app() {
        let app = |id: u8| SessionApp {
            name: String::from("a"),
            app_id: Some([id; 16]),
            code_hash: [7; 32],
        };
        let wd = Some(&[9u8; 32]);
        let a = identity_for(&app(1), wd).unwrap();
        assert_eq!(a.pub_sec1, identity_for(&app(1), wd).unwrap().pub_sec1);
        assert_ne!(a.pub_sec1, identity_for(&app(2), wd).unwrap().pub_sec1);
        assert!(a.keypair.public_key().check_point().unwrap());
    }

    #[test]
    fn aead_framing_kats() {
        let key_bytes = hex_to_bytes(KAT_AEAD_KEY_HEX);
        let sid = b64url_encode(&hex_to_bytes(KAT_SID_RAW_HEX));
        let ad = format!("POST:{}:{}", KAT_PATH, sid);

        let seal = |prefix_hex: &str, pt: &[u8]| -> Vec<u8> {
            let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).unwrap();
            let key = LessSafeKey::new(unbound);
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[..4].copy_from_slice(&hex_to_bytes(prefix_hex));
            nonce_bytes[4..].copy_from_slice(&0u64.to_be_bytes());
            let nonce = Nonce::assume_unique_for_key(nonce_bytes);
            let mut buf = pt.to_vec();
            key.seal_in_place_append_tag(nonce, Aad::from(ad.as_bytes()), &mut buf)
                .unwrap();
            cbor_encode_envelope(0, &buf)
        };

        assert_eq!(
            seal(KAT_C2S_PREFIX_HEX, KAT_REQUEST_PT),
            hex_to_bytes(KAT_REQUEST_ENV_HEX),
        );
        assert_eq!(
            seal(KAT_S2C_PREFIX_HEX, KAT_RESPONSE_PT),
            hex_to_bytes(KAT_RESPONSE_ENV_HEX),
        );

        // And the production decoder must round-trip the Go envelope.
        let (ctr, ct) = cbor_decode_envelope(&hex_to_bytes(KAT_REQUEST_ENV_HEX)).unwrap();
        assert_eq!(ctr, 0);
        assert_eq!(ct.len(), KAT_REQUEST_PT.len() + 16); // + GCM tag
    }

    #[test]
    fn cbor_roundtrip() {
        let env = cbor_encode_envelope(7, b"hello");
        let (ctr, ct) = cbor_decode_envelope(&env).unwrap();
        assert_eq!(ctr, 7);
        assert_eq!(ct, b"hello");
    }

    #[test]
    fn cbor_long_counter() {
        let env = cbor_encode_envelope(u64::MAX, &[0u8; 1024]);
        let (ctr, ct) = cbor_decode_envelope(&env).unwrap();
        assert_eq!(ctr, u64::MAX);
        assert_eq!(ct.len(), 1024);
    }

    #[test]
    fn b64_roundtrip() {
        let raw: Vec<u8> = (0u8..200).collect();
        let enc = b64url_encode(&raw);
        let dec = b64_decode(&enc).unwrap();
        assert_eq!(dec, raw);
    }
}
