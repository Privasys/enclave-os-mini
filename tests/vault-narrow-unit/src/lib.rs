// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Host-side tests of the vault's narrowed carry (crates/enclave-os-vault
//! narrow.rs) and of the servers that confirm a TEE principal (tee_servers.rs).
//! The vault crate itself builds only for SGX, so this crate
//! compiles its policy types and the narrowing rules on the host, unchanged.

#[allow(dead_code)]
#[path = "../../../crates/enclave-os-vault/src/types.rs"]
pub mod types;

#[path = "../../../crates/enclave-os-vault/src/narrow.rs"]
pub mod narrow;

#[path = "../../../crates/enclave-os-vault/src/tee_servers.rs"]
pub mod tee_servers;
