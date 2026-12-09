// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Deterministic ECDSA P-256 (RFC 6979) for replay-mode transactions.
//!
//! Every replica re-executes a transaction and must reproduce its
//! signatures byte for byte, so the nonce cannot be random. AWS-LC and ring
//! offer no deterministic ECDSA, so this one path uses RustCrypto's p256,
//! pinned to a release whose big-integer arithmetic is constant-time
//! (crypto-bigint 0.7.9 or later). It is the only use of p256 in the
//! enclave and stays an exception: the intended replacement is for the
//! leader to sign once, with AWS-LC, and for the signature to travel in the
//! log, so replicas take it instead of recomputing it.
//!
//! Outside a transaction, signing goes through `ring` with a random nonce.

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::DecodePrivateKey;

/// Signs `data` with the PKCS#8 P-256 key, deterministically (RFC 6979):
/// SHA-256, ASN.1 DER signature, the same bytes on every replica.
pub fn sign_p256_rfc6979(pkcs8: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let key = SigningKey::from_pkcs8_der(pkcs8)
        .map_err(|_| "failed to load signing key (RFC 6979)".to_string())?;
    let sig: DerSignature = key.sign(data);
    Ok(sig.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key (scalar [0x42; 32]) and the signature the earlier p256 0.13
    /// produced over the message below. RFC 6979 fixes the nonce, so any
    /// correct implementation gives the same bytes, and replicas on two
    /// builds agree during a roll.
    const PKCS8: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104204242424242424242424242424242424242424242424242424242424242424242a144034200043ad3861a95621392516bb593ef05583ed2e5866f5cb6260a3017237fd89b90afd0961c7e37075a6791a39c61f56295b02b6d26567b615e60aa41ee1c8e83388d";
    const MESSAGE: &[u8] = b"privasys replay vector";
    const SIG_P256_013: &str = "3045022100d181906aeaa15bfb07f1770f93ef94f1228c82181ced6cff7dbeda2dbb520883022013ef7998e2576d073c14e81f21e3393c9f034ebcb7feeacdfa2ed8b0b9067c24";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn the_signature_is_the_one_the_earlier_release_made() {
        let sig = sign_p256_rfc6979(&unhex(PKCS8), MESSAGE).unwrap();
        assert_eq!(sig, unhex(SIG_P256_013));
    }

    #[test]
    fn the_signature_verifies_and_repeats() {
        use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
        let pkcs8 = unhex(PKCS8);
        let a = sign_p256_rfc6979(&pkcs8, MESSAGE).unwrap();
        let b = sign_p256_rfc6979(&pkcs8, MESSAGE).unwrap();
        assert_eq!(a, b, "deterministic");
        // The public key sits at the end of the PKCS#8 document.
        let public = &pkcs8[pkcs8.len() - 65..];
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public).verify(MESSAGE, &a).unwrap();
        assert!(sign_p256_rfc6979(b"not a key", MESSAGE).is_err());
    }
}
