// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Host-side tests of the WASM runtime's export rules (crates/enclave-os-wasm
//! export_rules.rs): who may export a key (OID 6.2), and whether a narrowed
//! renewal still lets the app read its own key. The wasm crate itself builds
//! only for SGX.

#[path = "../../../crates/enclave-os-wasm/src/export_rules.rs"]
pub mod export_rules;
