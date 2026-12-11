// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! enclave-os-enclave: trusted core running inside the SGX enclave.
//!
//! This crate provides the core infrastructure for SGX enclave applications:
//! - RA-TLS ingress TCP server with per-session attestation
//! - Pluggable module architecture ([`modules::EnclaveModule`] trait)
//! - Sealed (encrypted) configuration bound to MRENCLAVE
//! - Config Merkle tree for auditable attestation
//! - Cryptographic primitives (AEAD, sealing)
//! - OCALL wrappers for host communication
//!
//! Business logic modules (egress, KV store, WASM, etc.) live in
//! separate crates and register themselves via
//! [`modules::register_module()`].
//!
//! ## Composition
//!
//! Module registration is controlled by Cargo features.  The `default-ecall`
//! feature provides an `ecall_run` that registers whichever modules are
//! enabled:
//!
//! | Feature | Module |
//! |---------|--------|
//! | `egress` | EgressModule (outbound HTTPS + attestation URLs) |
//! | `kvstore` | KvStoreModule (sealed AES-256-GCM storage) |
//! | `vault` | VaultModule (implies kvstore + egress) |
//! | `wasm` | WasmModule (implies kvstore + egress) |
//!
//! CMake maps `-DENABLE_VAULT=ON` etc. to Cargo features automatically.
//!
//! For fully custom registration, disable `default-ecall` and provide
//! your own `ecall_run` in an external composition crate:
//! 1. Depends on `enclave-os-enclave` with `default-features = false`
//!    and `features = ["sgx"]` (disabling `default-ecall`).
//! 2. Provides its own `#[no_mangle] pub extern "C" fn ecall_run(…)`.
//! 3. Calls [`ecall::init_enclave()`] → registers modules →
//!    [`ecall::finalize_and_run()`].
//!
//! **Build mode**: sysroot replacement.
//! `sgx_tstd` is compiled as `std` in a custom sysroot, so all crates
//! (including third-party deps like rustls) resolve `std` to `sgx_tstd`.
//! No `#![no_std]` or `extern crate sgx_tstd as std` is needed.

// sgx_types is provided by the sysroot (as a dependency of std/sgx_tstd).
// We access it via `extern crate` rather than a Cargo.toml dep to avoid
// having two copies of the same crate (sysroot vs. git).
extern crate sgx_types;

pub mod config_merkle;
pub mod cpuid_cache;
pub mod crypto;
#[cfg(feature = "wasm")]
pub mod direct;
pub mod ecall;
pub mod encauth;
pub mod modules;
pub mod ocall;
#[cfg(feature = "raft")]
pub mod peerlink;
#[cfg(feature = "raft")]
pub mod raftglue;
pub mod ratls;
pub mod read_budget;
pub mod relay_limits;
pub mod rpc_client;
pub mod sealed_config;
pub mod sealed_envelope;
pub mod session_identity;
pub mod sessionrelay;
pub mod sni_limits;
pub mod trustedtime;
// vaultkey registers the RA-TLS client-cert signer + attestation provider into
// egress, so it only compiles when egress is linked (vault/wasm/egress flavors).
// The base flavor has no egress, hence no vault-key path.
#[cfg(feature = "egress")]
pub mod vaultkey;

use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::OnceLock;

use std::sync::Mutex;

use crate::ratls::server::IngressServer;
use crate::rpc_client::RpcClient;

use enclave_os_common::queue::{SpscProducer, SpscConsumer};

// ---------------------------------------------------------------------------
//  Global state
// ---------------------------------------------------------------------------

/// Global RPC client (set by `ecall_init_channel`).
static RPC_CLIENT: OnceLock<RpcClient> = OnceLock::new();

/// Shutdown flag – set when `ecall_shutdown` is called.
static SHUTDOWN: AtomicBool = AtomicBool::new(false);
/// First-writer-wins bounded shutdown origin returned independently of logs.
static SHUTDOWN_ORIGIN: AtomicU16 = AtomicU16::new(0);

const ADOPTER_SHUTDOWN_ORIGIN_BASE: u16 = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub(crate) enum ShutdownOriginV1 {
    Unclassified = 1,
    IngressExplicitHttpRequest = 3,
    StateLockUnavailable = 5,
    ExternalEcall = 7,
}

/// Data channel: enclave → host TCP proxy (set by `ecall_init_data_channel`).
static DATA_TX: OnceLock<SpscProducer> = OnceLock::new();

/// Data channel: host TCP proxy → enclave (set by `ecall_init_data_channel`).
static DATA_RX: OnceLock<SpscConsumer> = OnceLock::new();

/// Configuration Merkle root – delegates to the [`config_merkle`] manifest.
///
/// Returns `None` before the tree is finalized during init.
pub fn config_merkle_root() -> Option<&'static [u8; 32]> {
    config_merkle::config_manifest().map(|m| m.root())
}

/// Global enclave application state, initialised by `ecall_run`.
pub struct EnclaveState {
    pub ingress_server: Option<IngressServer>,
}

static ENCLAVE_STATE: OnceLock<Mutex<EnclaveState>> = OnceLock::new();

/// Global OIDC configuration (set by `ecall_run` if `oidc` is in config).
static OIDC_CONFIG: OnceLock<enclave_os_common::oidc::OidcConfig> = OnceLock::new();

/// Set the global OIDC configuration.
pub fn set_oidc_config(config: enclave_os_common::oidc::OidcConfig) {
    let _ = OIDC_CONFIG.set(config);
}

/// Get the global OIDC configuration, if configured.
pub fn oidc_config() -> Option<&'static enclave_os_common::oidc::OidcConfig> {
    OIDC_CONFIG.get()
}

/// The identity provider binding (issuer, newline, audience) the enclave
/// verifies bearers with, for OID `1.3.6.1.4.1.65230.2.5` and the `core.oidc`
/// config leaf. `None` when no identity provider is configured.
pub fn idp_binding() -> Option<std::vec::Vec<u8>> {
    oidc_config().map(|c| enclave_os_common::platform_profile::idp_binding(&c.issuer, &c.audience))
}

/// Get a reference to the global enclave state.
pub fn state() -> &'static Mutex<EnclaveState> {
    ENCLAVE_STATE.get().expect("Enclave not initialised")
}

/// Get a reference to the global RPC client.
pub fn rpc_client_ref() -> &'static RpcClient {
    RPC_CLIENT.get().expect("RPC channel not initialised")
}

/// Get a reference to the data channel producer (enclave → host).
pub fn data_tx() -> &'static SpscProducer {
    DATA_TX.get().expect("Data channel not initialised")
}

/// Get a reference to the data channel consumer (host → enclave).
pub fn data_rx() -> &'static SpscConsumer {
    DATA_RX.get().expect("Data channel not initialised")
}

/// Check if shutdown has been requested.
pub fn is_shutdown() -> bool {
    SHUTDOWN.load(Ordering::Relaxed)
}

/// Initialise the enclave state.
pub fn init_state() -> Result<(), i32> {
    let st = EnclaveState {
        ingress_server: None,
    };
    ENCLAVE_STATE
        .set(Mutex::new(st))
        .map_err(|_| -1)?;
    Ok(())
}

/// Store the RPC client. Called once from `ecall_init_channel`.
pub fn set_rpc_client(client: RpcClient) -> Result<(), i32> {
    RPC_CLIENT.set(client).map_err(|_| -1)
}

/// Store the data channel endpoints. Called once from `ecall_init_data_channel`.
pub fn set_data_channel(tx: SpscProducer, rx: SpscConsumer) -> Result<(), i32> {
    DATA_TX.set(tx).map_err(|_| -1)?;
    DATA_RX.set(rx).map_err(|_| -1)?;
    Ok(())
}

/// Signal shutdown.
pub fn signal_shutdown() {
    signal_shutdown_with_origin(ShutdownOriginV1::Unclassified);
}

pub(crate) fn signal_shutdown_with_origin(origin: ShutdownOriginV1) {
    record_shutdown_origin(origin as u16);
    SHUTDOWN.store(true, Ordering::Release);
}

/// Signal a fail-closed adopter-owned shutdown with one bounded nonzero code.
///
/// Mini deliberately assigns no meaning to adopter codes. The embedding
/// composition owns their closed mapping. Code zero is invalid and is
/// retained as an unclassified origin rather than silently becoming success.
pub fn signal_shutdown_with_adopter_code(code: u8) {
    let origin = if code == 0 {
        ShutdownOriginV1::Unclassified as u16
    } else {
        ADOPTER_SHUTDOWN_ORIGIN_BASE + u16::from(code)
    };
    record_shutdown_origin(origin);
    SHUTDOWN.store(true, Ordering::Release);
}

fn record_shutdown_origin(origin: u16) {
    let _ = SHUTDOWN_ORIGIN.compare_exchange(0, origin, Ordering::AcqRel, Ordering::Acquire);
}

/// Return zero only for the two explicitly graceful stop origins.
pub(crate) fn shutdown_return_code() -> i32 {
    match SHUTDOWN_ORIGIN.load(Ordering::Acquire) {
        value
            if value == ShutdownOriginV1::IngressExplicitHttpRequest as u16
                || value == ShutdownOriginV1::ExternalEcall as u16 =>
        {
            0
        }
        0 => -(ShutdownOriginV1::Unclassified as i32),
        value => -i32::from(value),
    }
}
