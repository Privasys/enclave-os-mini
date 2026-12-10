// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The ACME account key.
//!
//! Derived in two steps, identical to the container runtime so the same
//! scheme holds on every enclave kind:
//!
//! 1. the direct-TLS branch of the app's vault-held key:
//!    HKDF-SHA256(secret, salt = `privasys-direct-tls/v1`, info = `branch`);
//! 2. the account key from the branch:
//!    HKDF-SHA256(branch, no salt, info = `privasys-acme-account/v1|<i>`) for
//!    i = 0, 1, ... until the 32 bytes are a valid P-256 scalar.
//!
//! Changing either label changes every app's ACME account, which breaks
//! every CAA record that pins one.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use aws_lc_rs::agreement::{PrivateKey, ECDH_P256};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

/// HKDF salt of the direct-TLS branch.
pub const BRANCH_LABEL: &str = "privasys-direct-tls/v1";
/// HKDF info prefix of the account key.
pub const ACCOUNT_LABEL: &str = "privasys-acme-account/v1";

/// The direct-TLS branch of an app's vault-held key. One-way: the branch
/// never reveals the key.
pub fn direct_branch(secret: &[u8]) -> Result<[u8; 32], String> {
    if secret.is_empty() {
        return Err("direct: no app key (the app has no vault-held key)".into());
    }
    let hk = Hkdf::<Sha256>::new(Some(BRANCH_LABEL.as_bytes()), secret);
    let mut out = [0u8; 32];
    hk.expand(b"branch", &mut out).map_err(|_| "direct: hkdf expand".to_string())?;
    Ok(out)
}

/// The ACME account key from the direct-TLS branch.
pub fn account_key(branch: &[u8]) -> Result<AccountKey, String> {
    if branch.is_empty() {
        return Err("direct: no key branch".into());
    }
    let hk = Hkdf::<Sha256>::new(None, branch);
    for i in 0..16 {
        let mut raw = [0u8; 32];
        hk.expand(format!("{ACCOUNT_LABEL}|{i}").as_bytes(), &mut raw)
            .map_err(|_| "direct: hkdf expand".to_string())?;
        if let Some(key) = AccountKey::from_scalar(&raw) {
            return Ok(key);
        }
    }
    Err("direct: no valid account key derived".into())
}

/// The ACME account key of an app, from its vault-held secret (the KEK on
/// a WASM runtime, the reconstructed volume key on the container runtime).
pub fn account_key_from_vault_secret(secret: &[u8]) -> Result<AccountKey, String> {
    account_key(&direct_branch(secret)?)
}

/// An ACME account key.
#[derive(Clone)]
pub struct AccountKey {
    signing: EcdsaKeyPair,
    x: [u8; 32],
    y: [u8; 32],
}

impl AccountKey {
    /// The key of a 32-byte big-endian scalar, or None when the scalar is not
    /// a valid P-256 private key (zero, or not below the group order), so the
    /// derivation tries the next candidate.
    fn from_scalar(raw: &[u8; 32]) -> Option<Self> {
        let public = PrivateKey::from_private_key(&ECDH_P256, raw)
            .ok()?
            .compute_public_key()
            .ok()?;
        let point = public.as_ref();
        if point.len() != 65 || point[0] != 0x04 {
            return None;
        }
        let signing = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            raw,
            point,
        )
        .ok()?;
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&point[1..33]);
        y.copy_from_slice(&point[33..65]);
        Some(AccountKey { signing, x, y })
    }

    /// An ES256 signature, in the fixed 64-byte r || s form JWS requires.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let sig = self
            .signing
            .sign(&SystemRandom::new(), message)
            .map_err(|_| "direct: account key signing failed".to_string())?;
        Ok(sig.as_ref().to_vec())
    }

    /// The uncompressed public point coordinates (x, y), 32 bytes each.
    pub fn coordinates(&self) -> ([u8; 32], [u8; 32]) {
        (self.x, self.y)
    }

    /// The public JWK, members in the lexicographic order RFC 7638 requires.
    pub fn jwk(&self) -> serde_json::Value {
        let (x, y) = self.coordinates();
        serde_json::json!({
            "crv": "P-256",
            "kty": "EC",
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
        })
    }

    /// The RFC 7638 JWK thumbprint, base64url: the second half of every key
    /// authorization.
    pub fn thumbprint(&self) -> String {
        let (x, y) = self.coordinates();
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(x),
            URL_SAFE_NO_PAD.encode(y)
        );
        URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
    }

    /// The key authorization of a challenge token (RFC 8555 section 8.1).
    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_key_is_stable_per_app_key() {
        let a = account_key(&direct_branch(b"app-one-key-0000000000000000000").unwrap()).unwrap();
        let a2 = account_key(&direct_branch(b"app-one-key-0000000000000000000").unwrap()).unwrap();
        let b = account_key(&direct_branch(b"app-two-key-0000000000000000000").unwrap()).unwrap();
        assert_eq!(a.coordinates(), a2.coordinates(), "upgrades keep the account (CAA pins it)");
        assert_ne!(a.coordinates(), b.coordinates(), "two apps never share an account");
        assert!(direct_branch(b"").is_err(), "no app key, no account");
    }

    /// The same derivation as the container runtime (Go: crypto/hkdf), so a
    /// given app key yields the same account on either enclave kind. The
    /// vector was produced with the Go implementation.
    #[test]
    fn matches_the_container_runtime() {
        let branch = direct_branch(&[0x11u8; 32]).unwrap();
        let key = account_key(&branch).unwrap();
        let (x, _) = key.coordinates();
        assert_eq!(hex(&branch), GO_BRANCH);
        assert_eq!(hex(&x), GO_X);
    }

    /// The account is a function of the vault-held secret alone: no build,
    /// host storage or data key enters it, so an adopter's CAA pin survives
    /// every runtime roll. Pinned to the container runtime's vector.
    #[test]
    fn the_account_depends_only_on_the_vault_secret() {
        let secret = [0x11u8; 32];
        let a = account_key_from_vault_secret(&secret).unwrap();
        let b = account_key_from_vault_secret(&secret).unwrap();
        assert_eq!(a.coordinates(), b.coordinates());
        assert_eq!(hex(&a.coordinates().0), GO_X, "same account as the container runtime");
        assert_ne!(
            account_key_from_vault_secret(&[0x12u8; 32]).unwrap().coordinates(),
            a.coordinates()
        );
    }

    /// Accounts the earlier implementation (RustCrypto p256 0.13) derived:
    /// vault secret, x, y, RFC 7638 thumbprint. The account must not change
    /// with the library: adopters' CAA records pin it.
    const P256_013_ACCOUNTS: [(&str, &str, &str, &str); 4] = [
        (
            "1111111111111111111111111111111111111111111111111111111111111111",
            "87d8038d04127a15a1a549849eb725694e04460696c8ec249e4c235029ea7bd2",
            "ab8f4c8f2ad73daabeca534f8caf82cbfcbaafa4a4b0c9b3d1d930fe7c4c9572",
            "PgayFOzzvmHwT70tczNGAuW8lMPcd5fCHpJbjFeeEUg",
        ),
        (
            "1212121212121212121212121212121212121212121212121212121212121212",
            "649e2d8697ffbf7b1630864974ccd140ef8b7800d579c3ff50667beec6337080",
            "ba67a115bfd4944ae7faa4296bf5090c382e7fc5e7b8217520b8ad58077c82ba",
            "AfLa2WgOgwuyQsZJ1hNbADDTJm0-B7hrOUf4hB_Nrg0",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            "2e2f63808f8bf38ed50767acff21fd795f47b504ad6581e99345afc3b1572e3b",
            "8fc69ef81cbf48a5fe68945d34febf8c4cfe331919b01b1c3afa50b604296ac0",
            "9m3GVqNC5B-oHDTbL9YWPrkDrDmOCwYPSS_THil7B-A",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "64f9a1cfefaea790ff372d6445f514f3f2d08aa2496b8763a0b3f539fa4745d3",
            "7c3a1d3b735d547d32696e0ba3b034e56ccba5398de5c828af9cbd853098a6fc",
            "P6srlXzdfmtQGOY-_qYYpeo_tgj_J65E5fq0aUsQSr4",
        ),
    ];

    /// A JWS signature the earlier implementation made with the first
    /// account above over `eyJhbGciOiJFUzI1NiJ9.e30`.
    const P256_013_SIG: &str = "e29d364b9f909a9fad74767bfdce3e05812033667a52b0f761bb82b632b5c8f855c58f0e6013599cd36784db3b00c4eebdc1a233f26f070069259764519ad62f";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn the_account_is_the_one_the_earlier_implementation_derived() {
        for (secret, x, y, thumb) in P256_013_ACCOUNTS {
            let key = account_key_from_vault_secret(&unhex(secret)).unwrap();
            let (kx, ky) = key.coordinates();
            assert_eq!(hex(&kx), x, "x for secret {secret}");
            assert_eq!(hex(&ky), y, "y for secret {secret}");
            assert_eq!(key.thumbprint(), thumb, "thumbprint for secret {secret}");
        }
    }

    #[test]
    fn signatures_verify_across_the_two_implementations() {
        use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
        let (_, x, y, _) = P256_013_ACCOUNTS[0];
        let mut point = vec![4u8];
        point.extend(unhex(x));
        point.extend(unhex(y));
        let public = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point);
        let msg = b"eyJhbGciOiJFUzI1NiJ9.e30";
        public.verify(msg, &unhex(P256_013_SIG)).expect("an earlier signature verifies");
        let key = account_key_from_vault_secret(&[0x11u8; 32]).unwrap();
        let sig = key.sign(msg).unwrap();
        assert_eq!(sig.len(), 64, "fixed r || s");
        public.verify(msg, &sig).expect("a new signature verifies under the pinned key");
    }

    /// The candidate rule is the earlier one: a scalar is taken when it is
    /// in [1, n - 1], so the derivation stops at the same candidate.
    #[test]
    fn the_scalar_range_is_the_earlier_one() {
        let n = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
        let n_minus_1 = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550";
        let arr = |h: &str| -> [u8; 32] { unhex(h).try_into().unwrap() };
        assert!(AccountKey::from_scalar(&[0u8; 32]).is_none(), "zero");
        assert!(AccountKey::from_scalar(&arr(n)).is_none(), "the order");
        assert!(AccountKey::from_scalar(&[0xffu8; 32]).is_none(), "above the order");
        assert!(AccountKey::from_scalar(&arr(n_minus_1)).is_some(), "n - 1");
        let mut one = [0u8; 32];
        one[31] = 1;
        assert!(AccountKey::from_scalar(&one).is_some(), "one");
    }

    const GO_BRANCH: &str = "62197995fca676a99c0d2598c1ed744907c7fe5e00b6c46e80a0068f37c51911";
    const GO_X: &str = "87d8038d04127a15a1a549849eb725694e04460696c8ec249e4c235029ea7bd2";

    fn hex(b: &[u8]) -> String {
        b.iter().map(|v| format!("{v:02x}")).collect()
    }

    #[test]
    fn thumbprint_is_rfc7638() {
        let key = account_key(&[7u8; 32]).unwrap();
        let jwk = key.jwk();
        let canonical = serde_json::to_string(&jwk).unwrap();
        // serde_json keeps insertion order with preserve_order off by sorting
        // keys alphabetically, which is exactly RFC 7638's order here.
        assert_eq!(
            key.thumbprint(),
            URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
        );
        assert!(key.key_authorization("tok").starts_with("tok."));
    }
}
