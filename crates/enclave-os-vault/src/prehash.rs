// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! ECDSA P-256 over a caller-supplied SHA-256 digest (raw ECDSA, no
//! re-hash): what PKCS#11 `CKM_ECDSA` and TLS stacks need. `ring` signs
//! messages only, so this goes through AWS-LC (constant-time P-256), the
//! library rustls already brings into the enclave.

use std::string::{String, ToString};
use std::vec::Vec;

use aws_lc_rs::digest::{Digest, SHA256};
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

/// Signs a 32-byte SHA-256 digest with a PKCS#8 P-256 key. Returns the
/// IEEE-P1363 fixed 64-byte r || s signature, the same shape as message
/// signing.
pub(crate) fn p256_sign_prehash(pkcs8: &[u8], digest: &[u8]) -> Result<Vec<u8>, String> {
    if digest.len() != 32 {
        return Err(std::format!(
            "prehash sign requires a 32-byte SHA-256 digest, got {}",
            digest.len()
        ));
    }
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
        .map_err(|_| "parse signing key (pkcs8) failed".to_string())?;
    let digest = Digest::import_less_safe(digest, &SHA256)
        .map_err(|_| "prehash sign requires a 32-byte SHA-256 digest".to_string())?;
    let sig = key
        .sign_digest(&digest)
        .map_err(|_| "ECDSA prehash sign failed".to_string())?;
    Ok(sig.as_ref().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PKCS#8 v1 P-256 key (scalar [0x42; 32]) with its public key, as
    /// the vault stores signing keys.
    const PKCS8: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104204242424242424242424242424242424242424242424242424242424242424242a144034200043ad3861a95621392516bb593ef05583ed2e5866f5cb6260a3017237fd89b90afd0961c7e37075a6791a39c61f56295b02b6d26567b615e60aa41ee1c8e83388d";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Signing SHA-256(m) as a raw digest gives a signature that a plain
    /// message verifier accepts over m: the digest is not hashed again.
    #[test]
    fn a_digest_signature_verifies_as_a_message_signature() {
        use ring::digest::{digest, SHA256 as RING_SHA256};
        use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
        let pkcs8 = unhex(PKCS8);
        let message = b"privasys prehash vector";
        let d = digest(&RING_SHA256, message);
        let sig = p256_sign_prehash(&pkcs8, d.as_ref()).unwrap();
        assert_eq!(sig.len(), 64, "fixed r || s");
        let public = &pkcs8[pkcs8.len() - 65..];
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public).verify(message, &sig).unwrap();
        assert!(
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public)
                .verify(b"another message", &sig)
                .is_err()
        );
    }

    #[test]
    fn only_a_32_byte_digest_and_a_p256_key_are_taken() {
        let pkcs8 = unhex(PKCS8);
        assert!(p256_sign_prehash(&pkcs8, &[0u8; 31]).is_err());
        assert!(p256_sign_prehash(&pkcs8, &[0u8; 33]).is_err());
        assert!(p256_sign_prehash(b"not a key", &[0u8; 32]).is_err());
    }
}
