// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Lightweight test proxy for `enclave-os-vault/src/prehash.rs`.
//!
//! The vault crate cannot be compiled outside SGX (transitive sgx_types dep),
//! so this crate includes the file via `#[path]`; its `#[cfg(test)]` module
//! then runs with `cargo test -p prehash-sign-unit`.

#[allow(dead_code)]
#[path = "../../../crates/enclave-os-vault/src/prehash.rs"]
mod prehash;
