// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! ECall entry points – functions called by the host into the enclave.
//!
//! With the SPSC queue architecture, only three ECALLs are needed:
//! - `ecall_init_channel`: receive shared-memory queue pointers
//! - `ecall_run`: main enclave entry – init subsystems, run event loop
//! - `ecall_shutdown`: signal graceful stop
//!
//! ## Composition
//!
//! When the `default-ecall` feature is enabled (the default), this module
//! provides an `ecall_run` that registers modules based on Cargo features:
//!
//! | Feature | Module | Implies |
//! |---------|--------|---------|
//! | `egress` | EgressModule | — |
//! | `kvstore` | KvStoreModule | — |
//! | `vault` | VaultModule | `kvstore`, `egress` |
//! | `wasm` | WasmModule | `kvstore`, `egress` |
//!
//! With no module features enabled, only HelloWorld is registered.
//! Features compose freely: `--features vault,wasm` registers all four.
//!
//! The CMake build system maps `-DENABLE_VAULT=ON` etc. to the
//! corresponding Cargo features.
//!
//! For fully custom registration logic, disable `default-ecall`:
//! 1. Depend on `enclave-os-enclave` with `default-features = false`
//!    and `features = ["sgx"]`.
//! 2. Provide your own `#[no_mangle] pub extern "C" fn ecall_run(…)`.
//! 3. Call [`init_enclave()`] to get the parsed config and sealed state.
//! 4. Construct modules and [`register_module()`](crate::modules::register_module) them.
//! 5. Call [`finalize_and_run()`] to build the Merkle tree, start the
//!    RA-TLS server, and enter the event loop.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::rpc_client::RpcClient;
use crate::ratls::attestation::CaContext;
use crate::ratls::server::IngressServer;
use crate::sealed_config::SealedConfig;
use crate::{enclave_log_info, enclave_log_error, ShutdownOriginV1};
use enclave_os_common::hex::{hex_decode, hex_encode};
use enclave_os_common::types::AEAD_KEY_SIZE;
use enclave_os_common::queue::{SpscProducer, SpscConsumer, SpscQueueHeader};
use enclave_os_common::channel;

// ==========================================================================
//  Host pointers
// ==========================================================================

extern "C" {
    /// SGX trusted runtime: 1 when `[addr, addr + size)` lies entirely
    /// outside the enclave.
    fn sgx_is_outside_enclave(addr: *const u8, size: usize) -> i32;
}

/// Whether `[ptr, ptr + len)` is non-empty and lies entirely in host memory.
fn outside_enclave(ptr: *const u8, len: usize) -> bool {
    !ptr.is_null() && len > 0 && unsafe { sgx_is_outside_enclave(ptr, len) } == 1
}

/// Largest startup configuration accepted from the host.
const MAX_CONFIG_LEN: u64 = 16 * 1024 * 1024;

/// Build the enclave's ends of a queue pair the host allocated: the
/// producer of `tx` and the consumer of `rx`. Both headers and both rings
/// must lie entirely outside the enclave; each ring's capacity is read once
/// from its header, validated, and used from enclave memory thereafter.
/// Nothing is logged: the RPC channel that carries logs may not exist yet.
fn host_queue_pair(
    tx_header: *mut u8,
    tx_buf: *mut u8,
    rx_header: *mut u8,
    rx_buf: *mut u8,
) -> Result<(SpscProducer, SpscConsumer), i32> {
    let hdr_len = core::mem::size_of::<SpscQueueHeader>();
    let hdr_align = core::mem::align_of::<SpscQueueHeader>();
    for h in [tx_header, rx_header] {
        if !outside_enclave(h, hdr_len) || (h as usize) % hdr_align != 0 {
            return Err(-1);
        }
    }
    let tx = unsafe { SpscProducer::from_raw(tx_header as *const SpscQueueHeader, tx_buf) }
        .map_err(|_| -1)?;
    let rx = unsafe { SpscConsumer::from_raw(rx_header as *const SpscQueueHeader, rx_buf as *const u8) }
        .map_err(|_| -1)?;
    if !outside_enclave(tx_buf, tx.capacity() as usize) || !outside_enclave(rx_buf, rx.capacity() as usize) {
        return Err(-1);
    }
    Ok((tx, rx))
}

// ==========================================================================
//  ecall_init_channel – set up the shared-memory RPC channel
// ==========================================================================

/// Called by the host to pass shared-memory queue pointers into the enclave.
///
/// # Parameters
/// - `enc_to_host_header`/`enc_to_host_buf`: queue for enclave→host requests
/// - `host_to_enc_header`/`host_to_enc_buf`: queue for host→enclave responses
/// - `capacity`: ring buffer size (same for both queues)
///
/// All pointers are in host (untrusted) memory. The enclave accesses them
/// directly – no OCALL needed for data transfer.
#[no_mangle]
pub extern "C" fn ecall_init_channel(
    enc_to_host_header: *mut u8,
    enc_to_host_buf: *mut u8,
    host_to_enc_header: *mut u8,
    host_to_enc_buf: *mut u8,
    _capacity: u64,
) -> i32 {
    if enc_to_host_header.is_null()
        || enc_to_host_buf.is_null()
        || host_to_enc_header.is_null()
        || host_to_enc_buf.is_null()
    {
        return -1;
    }

    // The enclave is the **producer** for enc_to_host and the **consumer**
    // for host_to_enc.
    let (request_tx, response_rx) =
        match host_queue_pair(enc_to_host_header, enc_to_host_buf, host_to_enc_header, host_to_enc_buf) {
            Ok(pair) => pair,
            Err(rc) => return rc,
        };

    let client = RpcClient::new(request_tx, response_rx);

    match crate::set_rpc_client(client) {
        Ok(()) => {
            // Use raw ocall_notify briefly to confirm init – or just return 0.
            0
        }
        Err(_) => -1,
    }
}

// ==========================================================================
//  ecall_init_data_channel – set up the data channel for TCP proxy
// ==========================================================================

/// Called by the host to pass the second pair of SPSC queue pointers for
/// the data channel (TCP proxy ↔ enclave).
///
/// # Parameters
/// - `enc_to_host_header`/`enc_to_host_buf`: enclave → host (TLS output)
/// - `host_to_enc_header`/`host_to_enc_buf`: host → enclave (raw TCP data)
/// - `capacity`: ring buffer size
#[no_mangle]
pub extern "C" fn ecall_init_data_channel(
    enc_to_host_header: *mut u8,
    enc_to_host_buf: *mut u8,
    host_to_enc_header: *mut u8,
    host_to_enc_buf: *mut u8,
    _capacity: u64,
) -> i32 {
    if enc_to_host_header.is_null()
        || enc_to_host_buf.is_null()
        || host_to_enc_header.is_null()
        || host_to_enc_buf.is_null()
    {
        return -1;
    }

    // The enclave is the **producer** for enc_to_host (TLS output to proxy)
    // and the **consumer** for host_to_enc (raw TCP data from proxy).
    let (data_tx, data_rx) =
        match host_queue_pair(enc_to_host_header, enc_to_host_buf, host_to_enc_header, host_to_enc_buf) {
            Ok(pair) => pair,
            Err(rc) => return rc,
        };

    match crate::set_data_channel(data_tx, data_rx) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

// ==========================================================================
//  init_enclave – parse config, CPUID, crypto self-tests, sealed config
// ==========================================================================

/// Initialise the enclave core: parse configuration, set up CPUID caching,
/// run cryptographic self-tests, and resolve the sealed configuration.
///
/// Returns the parsed [`EnclaveConfig`] and a mutable [`SealedConfig`].
/// The caller (either the default `ecall_run` or an adopter's custom one)
/// is responsible for registering modules and calling [`finalize_and_run()`].
pub fn init_enclave(
    config_json: *const u8,
    config_len: u64,
) -> Result<(EnclaveConfig, SealedConfig), i32> {
    // Parse config
    // The buffer is host memory ([user_check]): bounded, checked to lie
    // outside the enclave, and copied in before it is parsed.
    let config_copy: Vec<u8> = if !config_json.is_null() && config_len > 0 {
        if config_len > MAX_CONFIG_LEN || !outside_enclave(config_json, config_len as usize) {
            enclave_log_error!("Config buffer refused ({} bytes)", config_len);
            return Err(-2);
        }
        unsafe { core::slice::from_raw_parts(config_json, config_len as usize) }.to_vec()
    } else {
        b"{}".to_vec()
    };
    let config_bytes: &[u8] = &config_copy;

    let config: EnclaveConfig = match serde_json::from_slice(config_bytes) {
        Ok(c) => c,
        Err(e) => {
            enclave_log_error!("Config parse failed: {}", e);
            return Err(-2);
        }
    };

    // ── CPUID cache: must be initialised BEFORE any crypto ──────────
    // ring / rustls use CPUID for feature detection (SHA-NI, AES-NI, …).
    // Inside SGX, CPUID triggers #UD. We fetch results via OCALL once
    // at init and register a VEH to serve cached values thereafter.
    crate::cpuid_cache::init();

    // Crypto self-tests
    {
        let mut buf = [0u8; 32];
        if let Err(e) = getrandom::getrandom(&mut buf) {
            enclave_log_error!("getrandom FAILED: {}", e);
            return Err(-10);
        }
        use ring::rand::{SecureRandom, SystemRandom};
        if SystemRandom::new().fill(&mut buf).is_err() {
            enclave_log_error!("ring::rand FAILED");
            return Err(-11);
        }
        use ring::digest;
        let _ = digest::digest(&digest::SHA256, b"self-test");
    }
    enclave_log_info!("Crypto self-tests passed");

    // ── Resolve unified sealed config ──────────────────────────────
    let sealed_cfg = match resolve_sealed_config(&config) {
        Ok(cfg) => cfg,
        Err(e) => {
            enclave_log_error!("Sealed config resolution failed: {}", e);
            return Err(-12);
        }
    };
    enclave_log_info!("Sealed config resolved");

    // Register the OS RA-TLS client-certificate signer so outbound mutually-
    // attested connections (e.g. fetching a vault-backed KEK) can present a
    // measurement-bound client cert. The enclave CA never leaves the OS; egress
    // only ever asks the signer to mint for an OS-built identity.
    //
    // Both registrations target egress, so they are skipped on the base flavor
    // (no egress, no vault-key path).
    #[cfg(feature = "egress")]
    {
        crate::vaultkey::register_client_cert_signer(
            sealed_cfg.ca_cert_der.clone(),
            sealed_cfg.ca_key_pkcs8.clone(),
        );
        // Attestation provider: challenge-bound quotes (to authenticate this enclave
        // to the management-service vault directory over plain TLS) + self-MRENCLAVE
        // (so the wasm crate can pin the running runtime when self-authoring a vault
        // key policy). Reached from the wasm crate only via egress registration.
        crate::vaultkey::register_attestation_provider();
    }

    Ok((config, sealed_cfg))
}

// ==========================================================================
//  finalize_and_run – Merkle tree, RA-TLS server, event loop
// ==========================================================================

/// Build the config Merkle tree, start the RA-TLS server, and enter the
/// main event loop.
///
/// Call this after all modules have been registered and the sealed config
/// has been updated with any module-generated data.
///
/// This function **blocks** until shutdown is signalled. It re-seals the
/// config to disk before starting the server (persisting any module data
/// written during init).
pub fn finalize_and_run(_config: &EnclaveConfig, sealed_cfg: &SealedConfig) -> i32 {
    // Persist the (possibly updated) sealed config
    if let Err(e) = sealed_cfg.seal_to_disk() {
        enclave_log_error!("Failed to seal config: {}", e);
        return -12;
    }
    enclave_log_info!("Sealed config persisted to disk");

    // The session relay receives only a domain-separated derivative.
    crate::sessionrelay::install_identity_root(crate::session_identity::identity_root(
        &sealed_cfg.master_key(),
    ));

    // ── Config Merkle tree ─────────────────────────────────────────
    // Core leaves + module-contributed leaves → auditable root hash.
    let merkle_root = {
        let mut tree = crate::config_merkle::ConfigMerkleTree::new();

        // Core leaf (fixed order — append-only, never reorder)
        tree.push("core.ca_cert", Some(sealed_cfg.ca_cert_der.as_slice()));

        // Core leaf: attestation servers (canonical URL list)
        let as_canonical = enclave_os_common::attestation_servers::canonical_form();
        tree.push("core.attestation_servers", as_canonical.as_deref());

        // Module leaves (collected from all registered modules)
        for leaf in crate::modules::collect_module_config_leaves() {
            tree.push(leaf.name, leaf.data.as_deref());
        }

        // Core leaf, appended last so earlier positions keep their place:
        // the identity provider (issuer, newline, audience), or absent.
        let idp = crate::idp_binding();
        tree.push("core.oidc", idp.as_deref());

        tree.finalize()
    };
    enclave_log_info!("Config Merkle root: {}", hex_encode(&merkle_root));

    // Log the full manifest for auditability
    if let Some(manifest) = crate::config_merkle::config_manifest() {
        for (i, entry) in manifest.entries().iter().enumerate() {
            enclave_log_info!("  leaf[{}] {} = {}", i, entry.name, hex_encode(&entry.hash));
        }
    }

    // Initialise enclave state
    if let Err(code) = crate::init_state() {
        enclave_log_error!("init_state failed ({})", code);
        return code;
    }
    enclave_log_info!("Enclave state initialised");

    // Build CA context from sealed config
    let ca = match CaContext::from_parts(
        sealed_cfg.ca_cert_der.clone(),
        sealed_cfg.ca_key_pkcs8.clone(),
    ) {
        Ok(ca) => Arc::new(ca),
        Err(e) => {
            enclave_log_error!("CA validation failed: {}", e);
            return -20;
        }
    };

    // ── Per-app certificate store ──────────────────────────────────
    // Initialise the global CertStore and register initial app
    // identities collected from all modules. Modules that load apps
    // dynamically (e.g. WASM) will call cert_store().register()
    // at runtime.
    {
        let store = crate::ratls::cert_store::CertStore::new(ca.clone());
        let identities = crate::modules::collect_app_identities();
        let count = identities.len();
        for identity in identities {
            enclave_log_info!("Registering app identity: {}", identity.hostname);
            store.register(identity);
        }
        crate::ratls::cert_store::init_cert_store(store);
        if count > 0 {
            enclave_log_info!("CertStore initialised with {} app identities", count);
        } else {
            enclave_log_info!("CertStore initialised (no initial app identities)");
        }
    }

    // Direct domains: queue every registered app for a restore of its sealed
    // direct state (needs the cert store).
    #[cfg(feature = "wasm")]
    crate::direct::init();

    let server = IngressServer::new(ca, crate::data_tx());
    {
        let mut st = match crate::state().lock() {
            Ok(st) => st,
            Err(_) => return -22,
        };
        st.ingress_server = Some(server);
    }
    enclave_log_info!("RA-TLS ingress server initialised (data channel mode)");

    // Trusted time: restore the sealed floor and run the boot NTS fetch
    // now, before the first connection needs a time-sensitive decision.
    crate::trustedtime::boot();

    // Signal the host TCP proxy that the data channel consumer is ready.
    // The proxy blocks new connections until it receives this message.
    {
        let ready_msg = channel::encode_channel_msg(
            channel::ChannelMsgType::DataReady,
            0,
            &[],
        );
        crate::data_tx().send(&ready_msg);
        enclave_log_info!("DataReady sent to host TCP proxy");
    }

    // Egress sockets driven by the proxy, for requests running as tasks.
    #[cfg(feature = "egress")]
    enclave_os_egress::netchan::init(crate::data_tx());

    // Main event loop: read from data channel, dispatch to IngressServer
    let data_rx = crate::data_rx();
    while !crate::is_shutdown() {
        // Resume suspended requests that were woken (by data for their
        // egress connection, or a guest yielding after its fuel slice).
        #[cfg(feature = "wasm")]
        if enclave_os_wasm::executor::has_runnable() {
            if let Ok(mut st) = crate::state().lock() {
                if let Some(ref mut srv) = st.ingress_server {
                    srv.poll_tasks();
                }
            }
        }

        // Try to receive a data channel message
        match data_rx.try_recv() {
            Some(msg) => {
                // Decode the channel message
                match channel::decode_channel_msg(&msg) {
                    Some((msg_type, conn_id, payload)) => {
                        // Egress connections belong to the request tasks
                        // waiting on them.
                        #[cfg(feature = "egress")]
                        if channel::conn_id_is_egress(conn_id)
                            && msg_type != channel::ChannelMsgType::Tick
                        {
                            enclave_os_egress::netchan::handle_message(msg_type, conn_id, payload);
                            continue;
                        }
                        // Peer-port and outbound conn-id ranges, and the
                        // proxy's timer ticks, belong to the raft layer.
                        // Without it registered, refuse inbound peer
                        // connections politely instead of letting them
                        // wedge the ingress server.
                        if !channel::conn_id_is_ingress(conn_id)
                            || msg_type == channel::ChannelMsgType::Tick
                        {
                            #[cfg(feature = "raft")]
                            if crate::raftglue::handle_channel_msg(msg_type, conn_id, payload)
                            {
                                continue;
                            }
                            if msg_type == channel::ChannelMsgType::TcpNew {
                                crate::data_tx()
                                    .send(&channel::encode_tcp_close(conn_id));
                            }
                            continue;
                        }
                        let mut st = match crate::state().lock() {
                            Ok(st) => st,
                            Err(_) => {
                                enclave_log_error!(
                                    "MINI-CONTROL-SHUTDOWN: reason=StateLockUnavailable"
                                );
                                crate::signal_shutdown_with_origin(
                                    ShutdownOriginV1::StateLockUnavailable,
                                );
                                break;
                            }
                        };
                        if let Some(ref mut srv) = st.ingress_server {
                            srv.handle_message(msg_type, conn_id, payload);
                            if let Some(reason) = srv.shutdown_reason() {
                                enclave_log_error!(
                                    "MINI-CONTROL-SHUTDOWN: reason=Ingress({:?})",
                                    reason
                                );
                                let origin = match reason {
                                    crate::ratls::server::IngressShutdownReasonV1::ExplicitHttpRequest => {
                                        ShutdownOriginV1::IngressExplicitHttpRequest
                                    }
                                };
                                crate::signal_shutdown_with_origin(origin);
                            }
                        }
                    }
                    None => {
                        enclave_log_error!(
                            "Failed to decode data channel message ({} bytes)",
                            msg.len()
                        );
                    }
                }
            }
            None => {
                // No message available — yield
                core::hint::spin_loop();
            }
        }
    }

    enclave_log_info!("Event loop exited");
    crate::shutdown_return_code()
}

// ==========================================================================
//  ecall_run – default implementation (feature-gated)
// ==========================================================================

/// Default `ecall_run` that registers modules based on enabled Cargo features.
///
/// With no module features: registers only HelloWorld (smoke test).
/// With `--features vault`: registers Egress + KvStore + Vault.
/// With `--features wasm`: registers Egress + KvStore + Wasm.
/// Mix and match freely — `--features vault,wasm` registers all four.
///
/// For fully custom module registration, disable this feature
/// (`default-features = false`) and provide your own `ecall_run` in an
/// external composition crate.
///
/// Concurrency: this one ecall serves everything (every connection's TLS,
/// every module) on one TCS. AWS-LC's locks (enclave/src/awslc_libc_shim.c)
/// were stress-tested on that design only: adding an ecall that does TLS or
/// crypto, raising TCSNum, or spawning a thread needs the multi-TCS AWS-LC
/// stress first. A second reason: wasmtime's trap
/// statics (TRAP_PC/TRAP_FP, TRAP_TLS in enclave-os-wasm sgx_platform.rs) are
/// shared by every TCS, so wasm must keep running on this one TCS only.
#[cfg(feature = "default-ecall")]
#[no_mangle]
pub extern "C" fn ecall_run(config_json: *const u8, config_len: u64) -> i32 {
    // Register the OCall vtable so module crates (which depend on common,
    // not on enclave) can reach host services.
    enclave_os_common::ocall::register(enclave_os_common::ocall::OcallVtable {
        net_tcp_listen:    crate::ocall::net_tcp_listen,
        net_tcp_accept:    crate::ocall::net_tcp_accept,
        net_tcp_connect:   crate::ocall::net_tcp_connect,
        net_send:          crate::ocall::net_send,
        net_recv:          crate::ocall::net_recv,
        net_close:         crate::ocall::net_close,
        net_udp_bind:      crate::ocall::net_udp_bind,
        net_udp_send_to:   crate::ocall::net_udp_send_to,
        net_udp_recv_from: crate::ocall::net_udp_recv_from,
        net_udp_close:     crate::ocall::net_udp_close,
        kv_store_put:      crate::ocall::kv_store_put,
        kv_store_get:      |table, key| crate::ocall::kv_store_get(table, key, 0),
        kv_store_delete:   crate::ocall::kv_store_delete,
        kv_store_list_keys: crate::ocall::kv_store_list_keys,
        kv_store_write_batch: crate::ocall::kv_store_write_batch,
        kv_store_multi_get: crate::ocall::kv_store_multi_get,
        kv_store_scan:     crate::ocall::kv_store_scan,
        get_current_time:  crate::ocall::get_current_time,
        get_current_time_ms: crate::ocall::get_current_time_ms,
        log:               |level, msg| {
            let ll = match level {
                0 => enclave_os_common::types::LogLevel::Trace,
                1 => enclave_os_common::types::LogLevel::Debug,
                2 => enclave_os_common::types::LogLevel::Info,
                3 => enclave_os_common::types::LogLevel::Warn,
                _ => enclave_os_common::types::LogLevel::Error,
            };
            crate::ocall::log(ll, msg);
        },
        cert_store_register:   |identity| {
            // A (re)loaded app may hold sealed direct state to restore.
            #[cfg(feature = "wasm")]
            crate::direct::note_registered(&identity.hostname);
            crate::ratls::cert_store::cert_store().register(identity);
        },
        cert_store_unregister: |hostname| {
            crate::ratls::cert_store::cert_store().unregister(hostname)
        },
    });

    let (mut config, mut sealed_cfg) = match init_enclave(config_json, config_len) {
        Ok(pair) => pair,
        Err(code) => return code,
    };

    // ── OIDC configuration (global, used by auth layer) ──────────────
    // The identity provider is this build's (platform_profile): the host
    // chooses an audience among the compiled ones, and the first start pins
    // it in the sealed config, so a restart cannot switch it.
    if let Some(ref mut oidc) = config.oidc {
        use enclave_os_common::platform_profile as profile;
        if let Err(e) = profile::check_oidc(oidc) {
            enclave_log_error!("OIDC refused: {}", e);
            return -13;
        }
        match profile::check_audience_pin(sealed_cfg.get_module_data(profile::AUDIENCE_PIN_KEY), &oidc.audience) {
            Ok(Some(pin)) => sealed_cfg.set_module_data(profile::AUDIENCE_PIN_KEY, pin),
            Ok(None) => {}
            Err(e) => {
                enclave_log_error!("OIDC refused: {}", e);
                return -13;
            }
        }
        enclave_log_info!(
            "OIDC enabled: issuer={}, audience={}",
            oidc.issuer, oidc.audience
        );
        crate::set_oidc_config(oidc.clone());
        enclave_os_common::oidc::set_global_oidc_config(oidc.clone());
    } else {
        // A vault authorises people only through its identity provider.
        #[cfg(feature = "vault")]
        {
            enclave_log_error!("OIDC refused: a vault needs its identity provider (--oidc-issuer, --oidc-audience)");
            return -13;
        }
        #[cfg(not(feature = "vault"))]
        enclave_log_info!("OIDC not configured — auth layer disabled");
    }

    let mut _module_count: u32 = 0;

    // ── Core attestation servers ─────────────────────────────────────
    // Format: [{"url": "https://…", "token": "…"}, …]
    {
        use enclave_os_common::protocol::AttestationServer;

        // This build's servers must be listed; the host may add others. A
        // missing, malformed or blank list stops the enclave: without its
        // servers it would only refuse every quote it is asked to check.
        let servers: Vec<AttestationServer> = match config.extra.get("attestation_servers") {
            Some(v) => match serde_json::from_value(v.clone()) {
                Ok(list) => list,
                Err(e) => {
                    enclave_log_error!("attestation_servers: malformed list: {}", e);
                    return -14;
                }
            },
            None => Vec::new(),
        };
        #[cfg(feature = "egress")]
        {
            let urls: Vec<String> = servers.iter().map(|s| s.url.clone()).collect();
            if let Err(e) = enclave_os_common::platform_profile::check_attestation_servers(&urls) {
                enclave_log_error!("{} (--attestation-servers)", e);
                return -14;
            }
        }

        let (count, hash) = enclave_os_common::attestation_servers::init(servers);
        if count > 0 {
            let hash_hex = hash
                .map(|h| hex_encode(&h))
                .unwrap_or_default();
            enclave_log_info!(
                "Attestation servers: {} configured, hash={}",
                count,
                hash_hex,
            );
        }
    }

    // ── Egress module (outbound HTTPS) ───────────────────────────────
    #[cfg(feature = "egress")]
    {
        // Outbound TLS in this build trusts only the compiled web roots, so a
        // CA bundle from the host has no use here and is not loaded. A custom
        // composition may still pass one to EgressModule::new.
        if config.extra.contains_key("egress_ca_bundle_hex") {
            enclave_log_info!("egress_ca_bundle_hex is not used by this build; ignored");
        }
        let egress_pem: Option<Vec<u8>> = None;

        let (egress, cert_count) = match enclave_os_egress::EgressModule::new(egress_pem) {
            Ok(pair) => pair,
            Err(e) => {
                enclave_log_error!("EgressModule init failed: {}", e);
                return -30;
            }
        };
        enclave_log_info!("EgressModule: {} CA certs loaded", cert_count);
        crate::modules::register_module(Box::new(egress));
        _module_count += 1;
    }

    // ── KvStore module (sealed storage, MRENCLAVE-bound AES-256-GCM) ─
    #[cfg(feature = "kvstore")]
    {
        let kvstore = match enclave_os_kvstore::KvStoreModule::new(sealed_cfg.master_key()) {
            Ok(m) => m,
            Err(e) => {
                enclave_log_error!("KvStoreModule init failed: {}", e);
                return -31;
            }
        };
        crate::modules::register_module(Box::new(kvstore));
        _module_count += 1;
    }

    // ── Merkle module (authenticated KV store, versioned sparse tree) ─
    #[cfg(feature = "merkle")]
    {
        let store_name = config
            .extra
            .get("merkle_store_name")
            .and_then(|v| v.as_str())
            .unwrap_or("default");
        let merkle = match enclave_os_merkle::MerkleModule::new(
            sealed_cfg.master_key(),
            store_name,
        ) {
            Ok(m) => m,
            Err(e) => {
                enclave_log_error!("MerkleModule init failed: {}", e);
                return -35;
            }
        };
        crate::modules::register_module(Box::new(merkle));
        _module_count += 1;
    }

    // ── Raft module (attested consensus + clustered ledger) ──────────
    #[cfg(feature = "raft")]
    {
        // Config: raft_node_id (u64, required to activate),
        // raft_peers ({"<id>": "host:port"}), and raft_vault — the
        // cluster key lives in the vault constellation under a grant
        // policy and is released by attestation alone: fetching the
        // credential IS admission. There is no config-supplied key
        // path — a shared secret in host configuration would hand the
        // commitment key to the adversary the design defends against.
        if let Some(node_id) = config.extra.get("raft_node_id").and_then(|v| v.as_u64()) {
            let peers: std::collections::BTreeMap<u64, String> = config
                .extra
                .get("raft_peers")
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| {
                            Some((k.parse().ok()?, v.as_str()?.to_string()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let Some(vault) = config.extra.get("raft_vault").and_then(|v| v.as_object())
            else {
                enclave_log_error!(
                    "raft: raft_vault is required (the cluster key is vault-anchored; \
                     there is no config-supplied key)"
                );
                return -36;
            };
            let get = |k: &str| {
                vault.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
            };
            let str_list = |v: Option<&serde_json::Value>| -> Vec<String> {
                v.and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|s| s.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            // Addressing: the platform directory (mgmt_url) or an
            // inline constellation (BYOK — customer-owned vaults, no
            // platform involvement). Exactly one of the two.
            let addressing = if let Some(c) =
                vault.get("constellation").and_then(|v| v.as_object())
            {
                if vault.contains_key("mgmt_url") {
                    enclave_log_error!(
                        "raft: raft_vault takes either mgmt_url (directory) or \
                         constellation (direct), not both"
                    );
                    return -36;
                }
                let cget = |k: &str| {
                    c.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
                };
                crate::raftglue::VaultAddressing::Direct {
                    endpoints: str_list(c.get("endpoints")),
                    mrenclave_hex: cget("mrenclave"),
                    attestation_server: cget("attestation_server"),
                    ca_roots_hex: str_list(c.get("ca_roots")),
                    threshold: c
                        .get("threshold")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as usize,
                    oidc_issuer: cget("oidc_issuer"),
                    acceptable_tcb_statuses: str_list(c.get("acceptable_tcb_statuses")),
                }
            } else {
                let mgmt_url = get("mgmt_url");
                if mgmt_url.is_empty() {
                    enclave_log_error!(
                        "raft: raft_vault needs mgmt_url (directory) or \
                         constellation (direct)"
                    );
                    return -36;
                }
                crate::raftglue::VaultAddressing::Directory {
                    mgmt_url,
                    environment: {
                        let e = get("environment");
                        if e.is_empty() { "production".to_string() } else { e }
                    },
                }
            };
            let vcfg = crate::raftglue::RaftVaultConfig {
                addressing,
                handle: get("handle"),
                grant: get("grant"),
                app_id: vault
                    .get("app_id")
                    .and_then(|v| v.as_str())
                    .and_then(enclave_os_common::hex::hex_decode),
            };
            if vcfg.handle.is_empty() {
                enclave_log_error!("raft: raft_vault needs a handle");
                return -36;
            }
            let cluster_key: [u8; 32] = match crate::raftglue::resolve_cluster_key(&vcfg) {
                Ok(k) => k,
                Err(e) => {
                    enclave_log_error!("raft: cluster credential: {}", e);
                    return -36;
                }
            };
            let ca = match crate::ratls::attestation::CaContext::from_parts(
                sealed_cfg.ca_cert_der.clone(),
                sealed_cfg.ca_key_pkcs8.clone(),
            ) {
                Ok(ca) => ca,
                Err(e) => {
                    enclave_log_error!("raft: CA context: {}", e);
                    return -36;
                }
            };
            // Joining nodes supply the CLUSTER's original genesis
            // voter list (not including themselves).
            let genesis_voters: Option<Vec<u64>> = config
                .extra
                .get("raft_genesis_voters")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_u64()).collect());
            // Peer measurement pinning is policy-sourced, always: the
            // credential policy's Tees (owner-approved, refreshed
            // periodically) are the SOLE source of the admissible set.
            // The former config overrides are gone — refuse them
            // loudly rather than silently changing admission
            // semantics (same precedent as raft_cluster_key).
            if config.extra.contains_key("raft_pin_measurements")
                || config.extra.contains_key("raft_pin_measurement")
            {
                enclave_log_error!(
                    "raft: raft_pin_measurements / raft_pin_measurement were removed — \
                     the credential policy is the sole source of the admissible \
                     measurement set (stage + promote a Tee profile for upgrades)"
                );
                return -36;
            }
            // Acceptable Intel TCB statuses on peer quotes: tri-state
            // with vault semantics (absent = no check, [] = strict
            // floor-only, list = floor + list; Revoked never).
            let acceptable_tcb_statuses: Option<Vec<String>> = config
                .extra
                .get("raft_acceptable_tcb_statuses")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                });
            if let Some(set) = &acceptable_tcb_statuses {
                if set.iter().any(|s| s == "Revoked") {
                    enclave_log_error!(
                        "raft: Revoked can never be an acceptable TCB status"
                    );
                    return -36;
                }
            }
            // Link re-attestation window (fresh quotes): seconds,
            // default 24 h, 0 disables.
            let reattest_ticks = config
                .extra
                .get("raft_reattest_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(86_400)
                .saturating_mul(10);
            // Keep roughly this many applied entries in the log;
            // followers further behind catch up via snapshot transfer.
            let log_retain = config
                .extra
                .get("raft_log_retain")
                .and_then(|v| v.as_u64())
                .unwrap_or(1024);
            match crate::raftglue::RaftGlue::new(
                sealed_cfg.master_key(),
                cluster_key,
                node_id,
                peers,
                genesis_voters,
                ca,
                crate::raftglue::RaftNetConfig {
                    acceptable_tcb_statuses,
                    reattest_ticks,
                },
                vcfg,
                log_retain,
            ) {
                Ok(glue) => {
                    crate::raftglue::install(glue);
                    crate::modules::register_module(Box::new(crate::raftglue::RaftModule));
                    _module_count += 1;
                }
                Err(e) => {
                    enclave_log_error!("raft init failed: {}", e);
                    return -36;
                }
            }
        } else {
            enclave_log_info!("raft feature built but raft_node_id not configured — inactive");
        }
    }

    // ── Vault module (policy-gated secrets, JWT + mRA-TLS) ───────────
    #[cfg(feature = "vault")]
    {
        let vault = enclave_os_vault::VaultModule::new();
        crate::modules::register_module(Box::new(vault));
        _module_count += 1;
    }

    // ── FIDO2 module (WebAuthn authenticator ceremonies) ─────────────
    // Registered before the WASM module, so a FIDO2 message is handled by
    // the FIDO2 module and never offered to the WASM module first (security
    // review 2026-12-01).
    #[cfg(feature = "fido2")]
    {
        // The relying party and the AAGUID allowlist are this build's
        // (platform_profile), so they are part of the measurement. A host
        // may name them only to cross-check: a different value is refused.
        use enclave_os_common::platform_profile as profile;
        let rp_id = profile::FIDO2_RP_ID.to_string();
        let rp_name = profile::FIDO2_RP_NAME.to_string();
        let aaguids: Vec<String> = profile::fido2_aaguids().iter().map(|a| a.to_string()).collect();
        let host_str = |key: &str| config.extra.get(key).map(|v| v.as_str().map(str::to_string));
        for (key, want) in [("fido2_rp_id", &rp_id), ("fido2_rp_name", &rp_name)] {
            if let Some(given) = host_str(key) {
                if given.as_deref() != Some(want.as_str()) {
                    enclave_log_error!("{} differs from this build's; refusing to start", key);
                    return -37;
                }
            }
        }
        if let Some(v) = config.extra.get("fido2_aaguid_allowlist") {
            let given: Option<Vec<String>> = serde_json::from_value(v.clone()).ok();
            let mut given: Vec<String> = given.unwrap_or_default().iter().map(|a| a.to_ascii_lowercase()).collect();
            let mut want = aaguids.clone();
            given.sort();
            want.sort();
            if given != want {
                enclave_log_error!("fido2_aaguid_allowlist differs from this build's; refusing to start");
                return -37;
            }
        }
        let fido2 = match enclave_os_fido2::Fido2Module::new(rp_id, rp_name, &aaguids) {
            Ok(m) => m,
            Err(e) => {
                enclave_log_error!("Fido2Module init failed: {}", e);
                return -37;
            }
        };
        crate::modules::register_module(Box::new(fido2));
        _module_count += 1;
    }

    // ── WASM module (Component Model runtime) ────────────────────────
    #[cfg(feature = "wasm")]
    {
        let wasm = match enclave_os_wasm::WasmModule::new() {
            Ok(m) => m,
            Err(e) => {
                enclave_log_error!("WasmModule init failed: {}", e);
                return -34;
            }
        };
        // Leak to obtain a `'static` reference and install it as the
        // global handle so SDK host functions (e.g.
        // `set-attestation-extension`) can call back into the
        // module. The leaked allocation lives for the process
        // lifetime, which matches the module's intended scope.
        let wasm_static: &'static enclave_os_wasm::WasmModule = Box::leak(Box::new(wasm));
        enclave_os_wasm::install_global(wasm_static);
        // Sovereign sealing root (sovereign-data framework, Phase 1): a
        // domain-separated derivative of the MRENCLAVE-sealed master key.
        // The wasm crate receives only the derivative, never the master
        // key; the `sealing.get-seal-key` host function binds it further
        // to each calling app's own code hash.
        enclave_os_wasm::install_sovereign_root(
            enclave_os_wasm::sovereign_seal::derive_sovereign_root(&sealed_cfg.master_key()),
        );
        crate::modules::register_module(Box::new(enclave_os_wasm::WasmModuleHandle(wasm_static)));
        _module_count += 1;
    }

    // ── Fallback: HelloWorld only (no module features enabled) ───────
    #[cfg(not(any(
        feature = "egress",
        feature = "kvstore",
        feature = "merkle",
        feature = "raft",
        feature = "vault",
        feature = "wasm",
        feature = "fido2"
    )))]
    {
        crate::modules::register_module(Box::new(
            crate::modules::helloworld::HelloWorldModule,
        ));
        _module_count += 1;
    }

    enclave_log_info!("All modules registered ({} module(s))", _module_count);

    finalize_and_run(&config, &sealed_cfg)
}

// ==========================================================================
//  ecall_shutdown – graceful stop
// ==========================================================================

/// Runs on the second TCS while ecall_run may still hold the first. It only
/// signals the stop and drops the ingress server under the state mutex, which
/// the event loop holds whenever it uses that server, so AWS-LC objects are
/// freed one thread at a time. Doing more here (TLS, crypto, randomness)
/// needs a multi-TCS stress test of AWS-LC's locks (once, mutex, rwlock) first.
#[no_mangle]
pub extern "C" fn ecall_shutdown() -> i32 {
    enclave_log_info!("Enclave shutting down");
    crate::signal_shutdown_with_origin(ShutdownOriginV1::ExternalEcall);

    // Clean up subsystems
    if let Ok(mut st) = crate::state().lock() {
        st.ingress_server = None;
    }
    0
}

// ==========================================================================
//  Public types & helpers
// ==========================================================================

/// Enclave configuration parsed from JSON.
///
/// Core fields are deserialized into named fields. Module-specific config
/// is captured in [`extra`](Self::extra) via `#[serde(flatten)]`, so
/// adopters can read their module config with e.g.
/// `config.extra["egress_ca_bundle_hex"]`.
#[derive(serde::Deserialize)]
pub struct EnclaveConfig {
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_backlog")]
    pub backlog: i32,
    /// Hex-encoded DER of the intermediary CA certificate.
    pub ca_cert_hex: Option<String>,
    /// Hex-encoded PKCS#8 of the intermediary CA private key.
    pub ca_key_hex: Option<String>,
    /// OIDC provider configuration.  When present, all operations except
    /// `Healthz` require a valid bearer token in the JSON `"auth"` field.
    pub oidc: Option<enclave_os_common::oidc::OidcConfig>,
    /// Module-specific configuration (catch-all for unknown JSON fields).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

fn default_port() -> u16 { 443 }
fn default_backlog() -> i32 { 128 }

// ==========================================================================
//  Unified sealed config resolution
// ==========================================================================

/// Resolve the unified sealed configuration.
///
/// 1. Try to unseal an existing `SealedConfig` from disk.
/// 2. Override CA material if provided in the current config.
/// 3. Preserve any existing `module_data` from the sealed blob.
/// 4. Re-seal after modules have had a chance to update it
///    (done in [`finalize_and_run()`]).
///
/// This ensures that:
/// - First run requires `--ca-cert` + `--ca-key`.
/// - Subsequent restarts unseal everything automatically.
/// - Passing new config params on restart updates the sealed blob.
fn resolve_sealed_config(config: &EnclaveConfig) -> Result<SealedConfig, String> {
    // Try to unseal existing config from disk
    let existing = SealedConfig::unseal_from_disk().ok();
    let is_fresh = existing.is_none();

    // ── CA material: config params override sealed state ─────────────
    let (ca_cert_der, ca_key_pkcs8) = if let (Some(cert_hex), Some(key_hex)) =
        (&config.ca_cert_hex, &config.ca_key_hex)
    {
        let cert = hex_decode(cert_hex)
            .ok_or_else(|| String::from("ca_cert_hex is not valid hex"))?;
        let key = hex_decode(key_hex)
            .ok_or_else(|| String::from("ca_key_hex is not valid hex"))?;
        // Validate the key material early
        CaContext::from_parts(cert.clone(), key.clone())?;
        enclave_log_info!("CA loaded from config (cert={} B, key={} B)", cert.len(), key.len());
        (cert, key)
    } else if let Some(ref ex) = existing {
        enclave_log_info!("CA loaded from sealed config");
        (ex.ca_cert_der.clone(), ex.ca_key_pkcs8.clone())
    } else {
        return Err(
            "No CA material found on disk and none provided in config. \
             Pass --ca-cert + --ca-key on first run."
                .into(),
        );
    };

    // ── Module data: preserve from existing sealed config ────────────
    let module_data = if let Some(ref ex) = existing {
        enclave_log_info!("Loaded {} module data entries from sealed config", ex.module_data.len());
        ex.module_data.clone()
    } else {
        BTreeMap::new()
    };

    //  Master encryption key: reuse existing or generate fresh 
    let master_key: [u8; AEAD_KEY_SIZE] = if let Some(ref ex) = existing {
        enclave_log_info!("Master key loaded from sealed config");
        ex.master_key
    } else {
        let rng = ring::rand::SystemRandom::new();
        let mut key = [0u8; AEAD_KEY_SIZE];
        ring::rand::SecureRandom::fill(&rng, &mut key)
            .map_err(|_| String::from("Failed to generate master key"))?;
        enclave_log_info!("Generated fresh master encryption key");
        key
    };

    let cfg = SealedConfig {
        master_key,
        ca_cert_der,
        ca_key_pkcs8,
        module_data,
    };

    if is_fresh {
        enclave_log_info!("First run: sealed config created");
    } else {
        enclave_log_info!("Sealed config loaded from disk");
    }

    Ok(cfg)
}
