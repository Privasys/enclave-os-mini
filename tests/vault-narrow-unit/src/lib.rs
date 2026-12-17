// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Host-side tests of the vault's narrowed carry (crates/enclave-os-vault
//! narrow.rs), of the attestation verdict cache (verdict_cache.rs), of the servers that confirm a TEE principal (tee_servers.rs)
//! and of who may change which policy field (mutability.rs).
//! The vault crate itself builds only for SGX, so this crate
//! compiles its policy types and the narrowing rules on the host, unchanged.

#[allow(dead_code)]
#[path = "../../../crates/enclave-os-vault/src/types.rs"]
pub mod types;

#[path = "../../../crates/enclave-os-vault/src/narrow.rs"]
pub mod narrow;

#[path = "../../../crates/enclave-os-vault/src/tee_servers.rs"]
pub mod tee_servers;

#[path = "../../../crates/enclave-os-vault/src/mutability.rs"]
pub mod mutability;

#[path = "../../../crates/enclave-os-vault/src/anchor_state.rs"]
pub mod anchor_state;

#[path = "../../../crates/enclave-os-vault/src/carry_freeze.rs"]
pub mod carry_freeze;

#[path = "../../../crates/enclave-os-vault/src/verdict_cache.rs"]
pub mod verdict_cache;
