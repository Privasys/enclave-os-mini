// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Lightweight test proxy for `enclave-os-wasm/src/metrics.rs` (per-app
//! counters and the configure-then-freeze state reported to the control plane).
//!
//! The WASM crate cannot be compiled outside SGX (transitive sgx_types dep),
//! so this crate includes `metrics.rs` and the `limits.rs` it uses via
//! `#[path]`; their `#[cfg(test)]` modules then run with
//! `cargo test -p wasm-metrics-unit`.

#[allow(dead_code)]
#[path = "../../../crates/enclave-os-wasm/src/limits.rs"]
mod limits;

#[allow(dead_code)]
#[path = "../../../crates/enclave-os-wasm/src/metrics.rs"]
mod metrics;
