// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Commit certificates: quorum-signed attestations of `(index, root)`.
//!
//! Each node derives a P-256 signing key from a private seed (the
//! enclave master key, in production), announces the public key in its
//! `Hello`, and the leader registers keys through replicated
//! `RegisterKey` config entries. Followers sign every root report;
//! when a quorum of signatures agrees at an index, the leader
//! assembles a [`CommitCertificate`] — an auditable proof that the
//! cluster confirmed that state, verifiable offline against the
//! registered keys without trusting any single node. This closes the
//! Merkle store's restart-rollback residual for external verifiers.

use std::collections::BTreeMap;

use aws_lc_rs::agreement::{PrivateKey, ECDH_P256};
use aws_lc_rs::encoding::{AsBigEndian, EcPublicKeyCompressedBin};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING,
};
use ring::hmac;

use crate::core::LedgerRoot;
use crate::types::{Index, Membership, NodeId};

const SIGN_DOMAIN: &[u8] = b"enclave-os-raft:cert:v1";

/// The canonical signed preimage for `(index, root)`.
fn preimage(index: Index, root: &LedgerRoot) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIGN_DOMAIN.len() + 40);
    m.extend_from_slice(SIGN_DOMAIN);
    m.extend_from_slice(&index.to_le_bytes());
    m.extend_from_slice(root);
    m
}

/// A node's certificate signing key, derived deterministically from a
/// 32-byte seed (stable across restarts).
pub struct CertSigner {
    key: EcdsaKeyPair,
}

impl CertSigner {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        // Hash the seed into a valid P-256 scalar (retry on the
        // negligible out-of-range case).
        let k = hmac::Key::new(hmac::HMAC_SHA256, seed);
        let mut counter = 0u32;
        loop {
            let mut ctx = hmac::Context::with_key(&k);
            ctx.update(b"enclave-os-raft:signkey:v1");
            ctx.update(&counter.to_le_bytes());
            let candidate = ctx.sign();
            if let Some(key) = key_of_scalar(candidate.as_ref()) {
                return Self { key };
            }
            counter += 1;
        }
    }

    /// Compressed SEC1 public key (33 bytes).
    pub fn public_key(&self) -> Vec<u8> {
        let compressed: EcPublicKeyCompressedBin<'_> = self
            .key
            .public_key()
            .as_be_bytes()
            .expect("a P-256 public key compresses");
        compressed.as_ref().to_vec()
    }

    /// Sign `(index, root)`; fixed 64-byte `r ‖ s`.
    pub fn sign(&self, index: Index, root: &LedgerRoot) -> Vec<u8> {
        self.key
            .sign(&SystemRandom::new(), &preimage(index, root))
            .expect("ECDSA P-256 signing")
            .as_ref()
            .to_vec()
    }
}

/// The signing key of a 32-byte big-endian scalar, or None when the scalar
/// is not a valid P-256 private key (zero, or not below the group order).
fn key_of_scalar(raw: &[u8]) -> Option<EcdsaKeyPair> {
    let public = PrivateKey::from_private_key(&ECDH_P256, raw)
        .ok()?
        .compute_public_key()
        .ok()?;
    EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        raw,
        public.as_ref(),
    )
    .ok()
}

/// Verify one signature over `(index, root)` against a compressed SEC1
/// public key.
pub fn verify_sig(pubkey: &[u8], index: Index, root: &LedgerRoot, sig: &[u8]) -> bool {
    if pubkey.len() != 33 || sig.len() != 64 {
        return false;
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pubkey)
        .verify(&preimage(index, root), sig)
        .is_ok()
}

/// A quorum-signed attestation of the ledger state at a log index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitCertificate {
    pub index: Index,
    pub root: LedgerRoot,
    /// Signatures by node id (64-byte `r ‖ s` each).
    pub sigs: BTreeMap<NodeId, Vec<u8>>,
}

impl CommitCertificate {
    /// Verify the certificate against a membership: every signature
    /// must check out under that node's registered key, and the
    /// signers must form a quorum of the voters.
    pub fn verify(&self, membership: &Membership) -> bool {
        let mut valid = 0usize;
        for (node, sig) in &self.sigs {
            if !membership.is_voter(*node) {
                continue;
            }
            let Some(key) = membership.keys.get(node) else { continue };
            if verify_sig(key, self.index, &self.root, sig) {
                valid += 1;
            } else {
                return false; // a bad signature poisons the certificate
            }
        }
        valid >= membership.quorum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keys and signatures the earlier implementation (RustCrypto p256 0.13)
    /// produced: seed, compressed public key, signature over (7, [0xab; 32]).
    /// A node keeps its registered key across the change, and a certificate
    /// signed before it still verifies.
    const P256_013: [(&str, &str, &str); 2] = [
        (
            "0101010101010101010101010101010101010101010101010101010101010101",
            "022f688b0904bc50b988be091ffc14d8b054beb60cade618572e87fec074c0614e",
            "d4371e868d932463541a5c51197e91edb80798fb966db3d4aaf53ff04d14a7db47e4b6a17cdf3a5f0e27e3d75500173995bffe35cafd0b02ed3c97cb43e3ab4c",
        ),
        (
            "0202020202020202020202020202020202020202020202020202020202020202",
            "0379f87cb3fdb23f264f75f2468043dce52ce64176f7c1201d080b30d8ef3da18a",
            "ec4e0d9894b51f8c2c0e1a2e3d810799b0060f7e7d2385608a7d1ce4bd2f09501c0ac6949ab724281317a2724c4f6c5a1ececbbf843dbd5cd10e6601948099cc",
        ),
    ];

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn keys_and_signatures_match_the_earlier_implementation() {
        let root = [0xabu8; 32];
        for (seed, public, sig) in P256_013 {
            let seed: [u8; 32] = unhex(seed).try_into().unwrap();
            let signer = CertSigner::from_seed(&seed);
            assert_eq!(signer.public_key(), unhex(public), "same registered key");
            assert!(verify_sig(&unhex(public), 7, &root, &unhex(sig)), "an earlier signature verifies");
            let new_sig = signer.sign(7, &root);
            assert_eq!(new_sig.len(), 64, "fixed r || s");
            assert!(verify_sig(&unhex(public), 7, &root, &new_sig), "a new signature verifies");
            assert!(!verify_sig(&unhex(public), 8, &root, &new_sig), "bound to the index");
        }
    }

    #[test]
    fn the_scalar_range_is_the_earlier_one() {
        let n = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let mut n_minus_1 = n.clone();
        n_minus_1[31] -= 1;
        assert!(key_of_scalar(&[0u8; 32]).is_none(), "zero");
        assert!(key_of_scalar(&n).is_none(), "the order");
        assert!(key_of_scalar(&[0xffu8; 32]).is_none(), "above the order");
        assert!(key_of_scalar(&n_minus_1).is_some(), "n - 1");
    }
}
