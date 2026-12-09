// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Lightweight test proxy for `enclave-os-wasm/src/enclave_sdk/replay_sign.rs`.
//!
//! The WASM crate cannot be compiled outside SGX (transitive sgx_types dep),
//! so this crate includes the file via `#[path]`; its `#[cfg(test)]` module
//! then runs with `cargo test -p replay-sign-unit`.

#[allow(dead_code)]
#[path = "../../../crates/enclave-os-wasm/src/enclave_sdk/replay_sign.rs"]
mod replay_sign;
