// Copyright (c) Privasys. All rights reserve.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! RA-TLS ingress server — data-channel driven.
//!
//! The host TCP proxy accepts TCP connections, assigns a `conn_id`, and
//! shuttles raw encrypted bytes through the SPSC data channel. This
//! server processes those messages:
//!
//!   1. `TcpNew(conn_id, peer_addr)` — record a pending connection.
//!   2. `TcpData(conn_id, bytes)` — feed raw TLS bytes into the session.
//!      On first data for a new connection, parse the ClientHello,
//!      generate the RA-TLS certificate, create the TLS session.
//!   3. `TcpClose(conn_id)` — tear down the session.
//!
//! Outgoing TLS bytes (handshake responses, encrypted app data) are
//! written to the `data_enc_to_host` SPSC queue for the TCP proxy to
//! send on the wire.
//!
//! ## No OCALLs for I/O
//!
//! All network I/O is mediated by the data channel. The enclave never
//! calls `net_recv`/`net_send` for inbound connections. OCALLs are still
//! used for non-network operations (KV store, time, logging) via the
//! separate RPC channel.

use std::collections::BTreeMap;
use std::string::String;
use std::sync::Arc;
use std::vec::Vec;

use crate::modules;
use crate::ratls::attestation::{self, CaContext, LeafKey};
use crate::ratls::cert_store;
use crate::ratls::session::RaTlsSession;
use crate::{enclave_log_info, enclave_log_error};

use enclave_os_common::channel::{self, ChannelMsgType};
use enclave_os_common::queue::SpscProducer;

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::Acceptor;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, ServerConfig, SignatureScheme};

// ========================================================================
//  Session states
// ========================================================================

/// Per-connection state. A connection progresses through:
///   `Pending` → `Handshaking` → `Established`
enum SessionState {
    /// TCP connection accepted; ClientHello not yet complete.
    Pending {
        peer_addr: String,
        /// Raw TLS bytes received so far. A ClientHello can arrive split
        /// across several TcpData chunks (more likely now that the RA-TLS
        /// challenge extension enlarges it); accumulate until the record
        /// is complete before handing it to the rustls Acceptor.
        buffered: Vec<u8>,
    },
    /// TLS handshake is in progress.
    Handshaking(RaTlsSession),
    /// TLS handshake complete, processing application data.
    Established(RaTlsSession),
}

/// Upper bound on buffered ClientHello bytes while waiting for a
/// fragmented hello to complete. A TLS record maxes at 16 KiB; a real
/// ClientHello (even with the RA-TLS challenge extension) is ~1-2 KiB.
const MAX_PENDING_CLIENTHELLO: usize = 16 * 1024;

/// Closed reason why the ingress server requested a global enclave stop.
///
/// The reason is deliberately free of connection identifiers, request bytes,
/// TLS material and host/runtime error strings so it is safe to retain in
/// measured lifecycle evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IngressShutdownReasonV1 {
    ExplicitHttpRequest,
}

// ========================================================================
//  IngressServer
// ========================================================================

/// RA-TLS ingress server driven by data channel messages.
pub struct IngressServer {
    /// Per-connection state, keyed by conn_id from the TCP proxy.
    sessions: BTreeMap<u32, SessionState>,
    /// Intermediary CA for certificate generation.
    ca: Arc<CaContext>,
    /// Producer for `data_enc_to_host` — sends TLS bytes to the TCP proxy.
    data_tx: &'static SpscProducer,
    /// Shutdown flag.
    shutdown: bool,
    /// Per-hostname cached TLS configs (leaf certificate + key).
    cached_configs: BTreeMap<String, CachedConfig>,
    /// Per-hostname leaf keys, kept 24 h across re-mints (RA-TLS v2).
    leaf_keys: BTreeMap<String, LeafKey>,
    /// Every answerable leaf key by SHA-256(SPKI): current keys and keys
    /// rotated less than 15 minutes ago (the `leaf` of an attest request).
    leaf_by_spki: BTreeMap<[u8; 32], LeafKey>,
    /// Deterministic quotes, one per leaf key, cached for the key's lifetime.
    det_quotes: BTreeMap<[u8; 32], DetQuote>,
    /// Rate limit on sweeping retired keys out of `leaf_by_spki`.
    leaf_sweep: crate::sni_limits::Sweep,
    /// Requests suspended mid-handling (e.g. a guest waiting on egress),
    /// keyed by conn_id. A connection has at most one: HTTP/1.1 answers in
    /// order, so its next requests stay buffered in the session meanwhile.
    #[cfg(feature = "wasm")]
    pending: BTreeMap<u32, PendingRequest>,
}

/// A request whose handler suspended; answered when its task finishes.
#[cfg(feature = "wasm")]
struct PendingRequest {
    task: enclave_os_wasm::executor::Task<HttpHandleResult>,
    /// The request asked to close the connection after the response.
    close: bool,
}

/// Most requests suspended at once. Each holds a task stack, a guest fiber
/// stack and the guest's memory in the enclave heap; past this, requests run
/// to completion inline, blocking the event loop as they always did.
#[cfg(feature = "wasm")]
const MAX_PENDING_REQUESTS: usize = 8;

/// A cached ServerConfig for deterministic (non-challenge) connections.
struct CachedConfig {
    config: Arc<ServerConfig>,
    expires_at: u64,
    /// CertStore generation at the time this config was created.
    /// Used to detect stale caches after app register/unregister.
    store_generation: u64,
    /// SHA-256(SPKI) of the leaf key the config serves.
    spki_hash: [u8; 32],
}

/// The deterministic quote of a leaf key: report_data commits to the key and
/// the minute it was minted.
struct DetQuote {
    quote: Vec<u8>,
    quote_time: String,
    minted: u64,
}

impl IngressServer {
    /// Create a new ingress server.
    ///
    /// `data_tx` is the producer for the `data_enc_to_host` SPSC queue.
    /// The host TCP proxy reads from the other end and sends bytes on
    /// the wire.
    pub fn new(ca: Arc<CaContext>, data_tx: &'static SpscProducer) -> Self {
        Self {
            sessions: BTreeMap::new(),
            ca,
            data_tx,
            shutdown: false,
            cached_configs: BTreeMap::new(),
            leaf_keys: BTreeMap::new(),
            leaf_by_spki: BTreeMap::new(),
            det_quotes: BTreeMap::new(),
            leaf_sweep: crate::sni_limits::Sweep::new(),
            #[cfg(feature = "wasm")]
            pending: BTreeMap::new(),
        }
    }

    /// Process a single data channel message.
    ///
    /// Called from the enclave event loop for each message received on
    /// the `data_host_to_enc` queue.
    pub fn handle_message(
        &mut self,
        msg_type: ChannelMsgType,
        conn_id: u32,
        payload: &[u8],
    ) {
        match msg_type {
            ChannelMsgType::TcpNew => {
                let peer_addr = core::str::from_utf8(payload)
                    .unwrap_or("<invalid>")
                    .to_string();
                enclave_log_info!(
                    "New connection conn_id={} from {}", conn_id, peer_addr
                );
                self.sessions.insert(conn_id, SessionState::Pending {
                    peer_addr,
                    buffered: Vec::new(),
                });
            }

            ChannelMsgType::TcpData => {
                self.handle_tcp_data(conn_id, payload);
            }

            ChannelMsgType::TcpClose => {
                if let Some(state) = self.sessions.remove(&conn_id) {
                    if let SessionState::Established(mut session)
                        | SessionState::Handshaking(mut session) = state
                    {
                        let close_bytes = session.close_notify();
                        if !close_bytes.is_empty() {
                            self.send_to_proxy(conn_id, &close_bytes);
                        }
                    }
                    enclave_log_info!("Connection closed conn_id={}", conn_id);
                }
            }

            ChannelMsgType::DataReady => {
                // DataReady is an enclave→host signal; ignore if received inbound.
            }

            ChannelMsgType::TcpConnect
            | ChannelMsgType::TcpConnected
            | ChannelMsgType::UdpOpen
            | ChannelMsgType::Tick => {
                // Outbound-connection lifecycle messages belong to the
                // peer-link layer (routed by conn-id range before this
                // dispatch); the ingress server never initiates
                // connections, so seeing one here is a routing bug.
                enclave_log_error!(
                    "Outbound-connection message for conn_id={} reached the ingress server",
                    conn_id
                );
            }
        }
    }

    /// Are we shutting down?
    pub fn is_shutdown(&self) -> bool {
        self.shutdown_reason().is_some()
    }

    /// Return the exact bounded reason for a requested global stop.
    pub fn shutdown_reason(&self) -> Option<IngressShutdownReasonV1> {
        if self.shutdown {
            Some(IngressShutdownReasonV1::ExplicitHttpRequest)
        } else {
            None
        }
    }

    /// Invalidate cached cert for a hostname (called when an app is
    /// loaded/unloaded).
    pub fn invalidate_cached_config(&mut self, hostname: &str) {
        let key = crate::sni_limits::normalize_hostname(hostname);
        self.cached_configs.remove(&key);
    }

    // ====================================================================
    //  TCP data handling
    // ====================================================================

    /// Handle incoming TLS bytes for a connection.
    fn handle_tcp_data(&mut self, conn_id: u32, data: &[u8]) {
        // Take ownership of the session state to avoid borrow issues
        let state = match self.sessions.remove(&conn_id) {
            Some(s) => s,
            None => {
                enclave_log_error!(
                    "TcpData for unknown conn_id={}", conn_id
                );
                return;
            }
        };

        match state {
            SessionState::Pending { peer_addr, mut buffered } => {
                // Accumulate TLS bytes until the ClientHello record is
                // complete — it can arrive split across several TcpData
                // chunks. Re-feeding the whole buffer to a fresh Acceptor
                // each round is idempotent.
                buffered.extend_from_slice(data);
                match self.create_session(conn_id, &peer_addr, &buffered) {
                    Ok(Some(session)) => {
                        if session.is_handshaking() {
                            self.sessions.insert(
                                conn_id,
                                SessionState::Handshaking(session),
                            );
                        } else {
                            self.sessions.insert(
                                conn_id,
                                SessionState::Established(session),
                            );
                        }
                    }
                    Ok(None) => {
                        // Incomplete ClientHello — keep the bytes and wait
                        // for the next TcpData. Cap the buffer so a
                        // malformed/never-completing hello can't grow
                        // unbounded.
                        if buffered.len() > MAX_PENDING_CLIENTHELLO {
                            enclave_log_error!(
                                "ClientHello exceeded {} bytes for conn_id={}, dropping",
                                MAX_PENDING_CLIENTHELLO, conn_id
                            );
                            self.send_close(conn_id);
                        } else {
                            self.sessions.insert(
                                conn_id,
                                SessionState::Pending { peer_addr, buffered },
                            );
                        }
                    }
                    Err(e) => {
                        enclave_log_error!(
                            "Session creation failed for conn_id={}: {}",
                            conn_id, e
                        );
                        self.send_close(conn_id);
                    }
                }
            }

            SessionState::Handshaking(mut session) => {
                match self.process_session_data(conn_id, &mut session, data) {
                    Ok(()) => {
                        if session.is_handshaking() {
                            self.sessions.insert(
                                conn_id,
                                SessionState::Handshaking(session),
                            );
                        } else {
                            enclave_log_info!(
                                "TLS handshake complete for conn_id={}",
                                conn_id
                            );
                            // The client may have sent application data
                            // (e.g. an HTTP request) in the same TLS
                            // flight as the handshake Finished message.
                            // Dispatch any buffered requests now.
                            self.dispatch_requests(conn_id, &mut session);
                            self.sessions.insert(
                                conn_id,
                                SessionState::Established(session),
                            );
                        }
                    }
                    Err(e) => {
                        enclave_log_error!(
                            "Handshake error conn_id={}: {}", conn_id, e
                        );
                        self.send_close(conn_id);
                    }
                }
            }

            SessionState::Established(mut session) => {
                match self.process_session_data(conn_id, &mut session, data) {
                    Ok(()) => {
                        // Behind a suspended request, only a little more may
                        // be buffered: those bytes wait in the enclave heap
                        // until the request finishes.
                        #[cfg(feature = "wasm")]
                        if crate::read_budget::over_pending_limit(
                            self.pending.contains_key(&conn_id),
                            session.buffered_len(),
                        ) {
                            enclave_log_error!(
                                "conn_id={} buffered {} bytes behind a suspended request, closing",
                                conn_id,
                                session.buffered_len()
                            );
                            self.send_close(conn_id);
                            return;
                        }
                        // Dispatch any complete HTTP requests
                        self.dispatch_requests(conn_id, &mut session);
                        self.sessions.insert(
                            conn_id,
                            SessionState::Established(session),
                        );
                    }
                    Err(e) => {
                        enclave_log_error!(
                            "Session error conn_id={}: {}", conn_id, e
                        );
                        self.send_close(conn_id);
                    }
                }
            }
        }
    }

    /// Feed TLS bytes into a session and send any output back.
    fn process_session_data(
        &mut self,
        conn_id: u32,
        session: &mut RaTlsSession,
        data: &[u8],
    ) -> Result<(), &'static str> {
        session.feed_tls_bytes(data)?;
        let output = session.collect_tls_output()?;
        if !output.is_empty() {
            self.send_to_proxy(conn_id, &output);
        }
        Ok(())
    }

    /// Process all complete HTTP/1.1 requests from a session.
    fn dispatch_requests(&mut self, conn_id: u32, session: &mut RaTlsSession) {
        // Build per-connection request context with optional peer cert
        // and client challenge nonce (for bidirectional RA-TLS verification,
        // sent via TLS CertificateRequest extension 0xFFBB).
        //
        // OIDC claims are populated per-request in handle_http_request()
        // because different requests in the same session may carry
        // different tokens (or none — e.g. GET /healthz).
        loop {
            // HTTP/1.1 answers in order: while a request of this connection
            // is suspended, the next ones stay buffered in the session.
            #[cfg(feature = "wasm")]
            if self.pending.contains_key(&conn_id) {
                return;
            }
            match session.recv_http_request() {
                Ok(Some(mut http_req)) => {
                    // The leg comes from the connection, never a header.
                    http_req.direct = session.is_direct();
                    let close = http_req.connection_close;
                    // RA-TLS v2 evidence endpoint: served here, where the TLS
                    // session (its exporter, its peer certificate) is at hand.
                    // Every other request sees the peer evidence accepted so
                    // far on this connection and the connection's tag.
                    let result = if http_req.path == enclave_os_common::attest::ATTEST_PATH {
                        self.handle_attest(session, &http_req)
                    } else {
                        let base_ctx = enclave_os_common::modules::RequestContext {
                            peer_cert_der: session.peer_cert_der(),
                            peer_evidence: session.peer_evidence().cloned(),
                            attestation: session.attestation().to_string(),
                            oidc_claims: None,
                            fido2_user: None,
                            app_name: None,
                            bearer: None,
                        };
                        match self.run_request(conn_id, http_req, base_ctx, close) {
                            Some(result) => result,
                            // Suspended: `poll_tasks` answers it later.
                            None => return,
                        }
                    };

                    if !self.send_result(conn_id, session, result, close) {
                        return;
                    }
                }
                Ok(None) => break, // no more complete requests
                Err(e) => {
                    enclave_log_error!(
                        "recv_http_request error conn_id={}: {}", conn_id, e
                    );
                    // Send a 400 Bad Request before closing
                    let err_body = b"{\"error\":\"malformed request\"}";
                    if let Ok(tls_bytes) =
                        session.send_http_response(400, err_body, true)
                    {
                        if !tls_bytes.is_empty() {
                            self.send_to_proxy(conn_id, &tls_bytes);
                        }
                    }
                    self.send_close(conn_id);
                    return;
                }
            }
        }
    }

    /// Send a handled request's response. Returns `false` when the
    /// connection is finished (closed, or the enclave is shutting down).
    fn send_result(
        &mut self,
        conn_id: u32,
        session: &mut RaTlsSession,
        result: HttpHandleResult,
        close: bool,
    ) -> bool {
        let send_close = close || result.shutdown;
        let ct = result.content_type.as_deref().unwrap_or("application/json");
        match session.send_http_response_with_headers(
            result.status,
            ct,
            &result.extra_headers,
            &result.body,
            send_close,
        ) {
            Ok(tls_bytes) => {
                if !tls_bytes.is_empty() {
                    self.send_to_proxy(conn_id, &tls_bytes);
                }
            }
            Err(e) => {
                enclave_log_error!(
                    "send_http_response failed conn_id={}: {}",
                    conn_id, e
                );
                self.send_close(conn_id);
                return false;
            }
        }

        if result.shutdown {
            enclave_log_info!("Shutdown requested by conn_id={}", conn_id);
            self.shutdown = true;
            self.send_close(conn_id);
            return false;
        }

        if close {
            self.send_close(conn_id);
            return false;
        }
        true
    }

    /// Handle a request as a task, so that it can suspend while it waits
    /// (a guest call waiting on egress) and let other connections be served.
    /// Returns the result if the request finished without suspending.
    #[cfg(feature = "wasm")]
    fn run_request(
        &mut self,
        conn_id: u32,
        http_req: enclave_os_common::protocol::HttpRequest,
        base_ctx: enclave_os_common::modules::RequestContext,
        close: bool,
    ) -> Option<HttpHandleResult> {
        use enclave_os_wasm::executor::Task;

        if self.pending.len() >= MAX_PENDING_REQUESTS {
            return Some(handle_http_request_with_session(&http_req, &base_ctx));
        }
        let mut task =
            match Task::spawn(move || handle_http_request_with_session(&http_req, &base_ctx)) {
                Ok(task) => task,
                Err(e) => {
                    enclave_log_error!("request task for conn_id={}: {}", conn_id, e);
                    return Some(HttpHandleResult::err(503, "enclave busy"));
                }
            };
        match task.resume() {
            Some(result) => Some(result),
            None => {
                self.pending.insert(conn_id, PendingRequest { task, close });
                None
            }
        }
    }

    #[cfg(not(feature = "wasm"))]
    fn run_request(
        &mut self,
        _conn_id: u32,
        http_req: enclave_os_common::protocol::HttpRequest,
        base_ctx: enclave_os_common::modules::RequestContext,
        _close: bool,
    ) -> Option<HttpHandleResult> {
        Some(handle_http_request_with_session(&http_req, &base_ctx))
    }

    /// Resume the suspended requests that were woken, and answer those that
    /// finish. Called from the enclave event loop.
    #[cfg(feature = "wasm")]
    pub fn poll_tasks(&mut self) {
        if !enclave_os_wasm::executor::take_runnable() || self.pending.is_empty() {
            return;
        }
        let woken: Vec<u32> = self
            .pending
            .iter()
            .filter(|(_, p)| p.task.is_woken())
            .map(|(conn_id, _)| *conn_id)
            .collect();
        for conn_id in woken {
            let Some(mut pending) = self.pending.remove(&conn_id) else {
                continue;
            };
            match pending.task.resume() {
                None => {
                    self.pending.insert(conn_id, pending);
                }
                Some(result) => self.finish_request(conn_id, result, pending.close),
            }
        }
    }

    /// Answer a request that finished after suspending, then carry on with
    /// the requests its connection buffered meanwhile.
    #[cfg(feature = "wasm")]
    fn finish_request(&mut self, conn_id: u32, result: HttpHandleResult, close: bool) {
        match self.sessions.remove(&conn_id) {
            Some(SessionState::Established(mut session)) => {
                if self.send_result(conn_id, &mut session, result, close) {
                    self.dispatch_requests(conn_id, &mut session);
                }
                self.sessions.insert(conn_id, SessionState::Established(session));
            }
            Some(other) => {
                self.sessions.insert(conn_id, other);
            }
            // The connection went away while the request ran.
            None => {}
        }
    }

    // ====================================================================
    //  Connection setup (ClientHello → TLS session)
    // ====================================================================

    /// Create a TLS session from the first TCP data (ClientHello).
    ///
    /// 1. Parse ClientHello for nonce (0xFFBB) and SNI (0x0000).
    /// 2. Generate appropriate certificate.
    /// 3. Feed the data into `rustls::server::Acceptor`.
    /// 4. Build the `ServerConnection` and wrap in `RaTlsSession`.
    /// 5. Collect and send any handshake output (ServerHello etc.).
    /// Try to create a TLS session from the accumulated ClientHello bytes.
    ///
    /// Returns `Ok(None)` when `raw` does not yet hold a complete
    /// ClientHello — the caller buffers more TcpData and retries.
    fn create_session(
        &mut self,
        conn_id: u32,
        _peer_addr: &str,
        raw: &[u8],
    ) -> Result<Option<RaTlsSession>, String> {
        // Feed the bytes into a rustls Acceptor and confirm the
        // ClientHello is complete BEFORE parsing it: a partial hello would
        // yield a truncated challenge nonce / SNI.
        let mut acceptor = Acceptor::default();
        {
            let mut cursor = std::io::Cursor::new(raw);
            if acceptor.read_tls(&mut cursor).is_err() {
                return Err(format!(
                    "Acceptor read_tls failed for conn_id={}", conn_id
                ));
            }
        }

        let accepted = match acceptor.accept() {
            Ok(Some(a)) => a,
            Ok(None) => return Ok(None), // Incomplete — caller waits for more.
            Err(e) => {
                return Err(format!(
                    "Acceptor error for conn_id={}: {:?}", conn_id, e
                ));
            }
        };

        // Complete ClientHello: parse it for the challenge nonce and SNI.
        let hello = attestation::parse_client_hello(raw);
        if let Some(ref sni) = hello.sni {
            enclave_log_info!("SNI: {} (conn_id={})", sni, conn_id);
        }

        // A direct adopter name picks its certificate by the ALPN offered
        // (crate::direct); everything else gets the v2 leaf of its SNI.
        #[cfg(feature = "wasm")]
        let (config, direct_leg) = {
            let alpn: Vec<String> = accepted
                .client_hello()
                .alpn()
                .map(|protos| protos.map(|p| String::from_utf8_lossy(p).into_owned()).collect())
                .unwrap_or_default();
            match crate::direct::tls_for(hello.sni.as_deref(), &alpn)? {
                crate::direct::DirectTls::Serve { config, direct } => (config, direct),
                crate::direct::DirectTls::RaTls | crate::direct::DirectTls::NotDirect => {
                    (self.tls_config_for(&hello.sni)?.config, false)
                }
            }
        };
        #[cfg(not(feature = "wasm"))]
        let (config, direct_leg) = (self.tls_config_for(&hello.sni)?.config, false);

        // Create the ServerConnection
        let server_conn = match accepted.into_connection(config) {
            Ok(conn) => conn,
            Err(e) => {
                return Err(format!(
                    "into_connection failed for conn_id={}: {:?}",
                    conn_id, e
                ));
            }
        };

        let mut session = RaTlsSession::new(server_conn);
        session.set_direct(direct_leg);

        // Collect any initial handshake output (ServerHello, etc.)
        let output = session.collect_tls_output()
            .map_err(|e| format!("collect_tls_output: {}", e))?;
        if !output.is_empty() {
            self.send_to_proxy(conn_id, &output);
        }

        Ok(Some(session))
    }

    // ====================================================================
    //  TLS config resolution (same logic as before)
    // ====================================================================

    /// Obtain a `ServerConfig` for this connection: the v2 leaf of the SNI,
    /// minted for the hostname's current leaf key. The config is cached until
    /// the key rotates (24 h) or the cert store changes (an app registered,
    /// a dependency set updated); a store change re-mints with the SAME key,
    /// so a deterministic quote minted for it stays valid.
    fn tls_config_for(
        &mut self,
        sni: &Option<String>,
    ) -> Result<TlsConfigResult, String> {
        // Keyed by the normalised name when it names a registered app; every
        // other name shares one entry, so unknown names add nothing.
        let normalized = sni.as_deref().map(crate::sni_limits::normalize_hostname);
        let app_data = normalized
            .as_deref()
            .and_then(|h| cert_store::cert_store().resolve(h));
        let cache_key = crate::sni_limits::cache_key(
            normalized.as_deref().unwrap_or(""),
            app_data.is_some(),
        );
        let app_data = if cache_key.is_empty() { None } else { app_data };
        // Our own leaf: stamped with trusted time, or with the frozen floor
        // when there is none (validity is the client's check, not ours).
        let now = crate::trustedtime::issue_secs();
        let current_gen = cert_store::cert_store().generation();
        let key = self.leaf_key_for(&cache_key, now)?;

        if let Some(cached) = self.cached_configs.get(&cache_key) {
            if now < cached.expires_at
                && cached.store_generation == current_gen
                && cached.spki_hash == key.spki_hash
            {
                return Ok(TlsConfigResult { config: cached.config.clone() });
            }
        }

        let tls_result = build_tls_config(&self.ca, &key, app_data.as_ref(), now)?;
        crate::sni_limits::make_room(
            &mut self.cached_configs,
            &cache_key,
            crate::sni_limits::MAX_NAME_ENTRIES,
        );
        self.cached_configs.insert(cache_key, CachedConfig {
            config: tls_result.config.clone(),
            expires_at: key.created + attestation::DETERMINISTIC_VALIDITY_SECS,
            store_generation: current_gen,
            spki_hash: key.spki_hash,
        });
        Ok(tls_result)
    }

    // ====================================================================
    //  Data channel output helpers
    // ====================================================================

    /// Send TLS bytes to the TCP proxy via the data channel.
    ///
    /// Large payloads are split into chunks to stay under
    /// `MAX_CHANNEL_PAYLOAD` (1 MiB) — the host-side decoder rejects
    /// anything larger.
    fn send_to_proxy(&self, conn_id: u32, tls_bytes: &[u8]) {
        // Leave room for the 5-byte channel message header.
        const CHUNK: usize = channel::MAX_CHANNEL_PAYLOAD;
        for chunk in tls_bytes.chunks(CHUNK) {
            let msg = channel::encode_tcp_data(conn_id, chunk);
            self.data_tx.send(&msg);
        }
    }

    /// Send a TcpClose to the TCP proxy.
    fn send_close(&self, conn_id: u32) {
        let msg = channel::encode_tcp_close(conn_id);
        self.data_tx.send(&msg);
    }
}

impl Drop for IngressServer {
    fn drop(&mut self) {
        // Close all active sessions
        let conn_ids: Vec<u32> = self.sessions.keys().copied().collect();
        for conn_id in conn_ids {
            if let Some(state) = self.sessions.remove(&conn_id) {
                if let SessionState::Established(mut session)
                    | SessionState::Handshaking(mut session) = state
                {
                    let close_bytes = session.close_notify();
                    if !close_bytes.is_empty() {
                        self.send_to_proxy(conn_id, &close_bytes);
                    }
                }
                self.send_close(conn_id);
            }
        }
    }
}

// ---------------------------------------------------------------------------
//  TLS configuration helpers
// ---------------------------------------------------------------------------

// ── Permissive client-certificate verifier ────────────────────────────────
//
// The server optionally accepts client certificates but does NOT require
// them (browsers never present one). There is no X.509 chain validation:
// trust in a client never comes from a CA. A TEE caller proves itself after
// the handshake with evidence bound to its leaf key and this connection
// (`handle_attest`); a holder-of-key caller is trusted for its certificate.
//
// What the handshake does establish is that the client holds the private key
// of the certificate it presented: its CertificateVerify signature is checked
// against that certificate's key. Without that, certificate bytes, which are
// not secret, would stand in for the key wherever a consumer binds to them.

/// A [`ClientCertVerifier`] that *optionally* accepts any client cert, and
/// requires the client to prove it holds that cert's private key.
///
/// * `client_auth_mandatory()` returns `false` → browsers may skip.
/// * `verify_client_cert()` always succeeds → no CA, no chain.
/// * `verify_tls1{2,3}_signature()` check the handshake signature against the
///   presented certificate's public key.
#[derive(Debug)]
struct PermissiveClientAuth {
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for PermissiveClientAuth {
    fn offer_client_auth(&self) -> bool {
        true // ask for a client cert in the CertificateRequest
    }

    fn client_auth_mandatory(&self) -> bool {
        false // don't close the connection if client declines
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[] // no CA hints — accept any issuer
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        // No CA and no chain: trust comes from evidence or holder-of-key, above.
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }
}

/// Result of building a TLS config for a single connection.
struct TlsConfigResult {
    config: Arc<ServerConfig>,
}

/// Build a `ServerConfig` serving the v2 leaf of `key` (per-app when `app` is
/// given), with optional client certificates (a caller that presents one
/// proves it after the handshake, see `handle_attest`).
fn build_tls_config(
    ca: &CaContext,
    key: &LeafKey,
    app: Option<&cert_store::AppCertData>,
    now: u64,
) -> Result<TlsConfigResult, String> {
    let result = match app {
        Some(a) => attestation::generate_app_certificate(ca, key, a, now)?,
        None => attestation::generate_ratls_certificate(ca, key, now)?,
    };

    let certs: Vec<CertificateDer<'static>> = result.cert_chain_der
        .into_iter()
        .map(|der| CertificateDer::from(der).into_owned())
        .collect();

    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(result.pkcs8_key));

    // Serving TLS never waits on trusted time (see ServingTime): the
    // enclave, and the clock poll route above all, stays reachable while
    // trusted time is failing closed.
    let config = ServerConfig::builder_with_details(
        Arc::new(default_provider()),
        Arc::new(crate::trustedtime::ServingTime),
    )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS config error: {:?}", e))?
        .with_client_cert_verifier(Arc::new(PermissiveClientAuth {
            algs: default_provider().signature_verification_algorithms,
        }))
        .with_single_cert(certs, key)
        .map_err(|e| format!("cert chain error: {:?}", e))?;

    Ok(TlsConfigResult { config: Arc::new(config) })
}

// ---------------------------------------------------------------------------
//  HTTP request handling
// ---------------------------------------------------------------------------

/// Result of handling an HTTP request.
struct HttpHandleResult {
    status: u16,
    body: Vec<u8>,
    shutdown: bool,
    /// Optional Content-Type override (defaults to `application/json`).
    content_type: Option<String>,
    /// Extra response headers (e.g. `X-Privasys-EncAuth-Reject`).
    extra_headers: Vec<(String, String)>,
}

impl HttpHandleResult {
    fn ok(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            body,
            shutdown: false,
            content_type: None,
            extra_headers: Vec::new(),
        }
    }
    fn err(status: u16, msg: &str) -> Self {
        Self {
            status,
            body: format!("{{\"error\":\"{}\"}}", msg).into_bytes(),
            shutdown: false,
            content_type: None,
            extra_headers: Vec::new(),
        }
    }
    fn shutdown() -> Self {
        Self {
            status: 200,
            body: b"{}".to_vec(),
            shutdown: true,
            content_type: None,
            extra_headers: Vec::new(),
        }
    }
    fn json(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            body,
            shutdown: false,
            content_type: None,
            extra_headers: Vec::new(),
        }
    }
    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.extra_headers.push((name.to_string(), value.to_string()));
        self
    }
}

/// Handle a complete HTTP/1.1 request.
///
/// Routes are:
///   GET  /healthz             — liveness probe (no auth)
///   GET  /readyz              — readiness probe (monitoring+)
///   GET  /status              — module statuses (monitoring+)
///   GET  /metrics             — enclave metrics (monitoring+)
///   PUT  /attestation-servers — update attestation servers (manager)
///   POST /data                — module dispatch (module-dependent)
///   POST /shutdown            — graceful shutdown (manager)
///   PUT  /clock/config        — trusted-clock monitor config (manager)
///   POST /clock/poll          — monitor floor poll (Ed25519-signed body, no bearer)
///
/// Auth is via `Authorization: Bearer <token>` header.
fn handle_http_request(
    http_req: &enclave_os_common::protocol::HttpRequest,
    base_ctx: &enclave_os_common::modules::RequestContext,
) -> HttpHandleResult {
    use enclave_os_common::protocol::HttpMethod;

    match (&http_req.method, http_req.path.as_str()) {
        // ── Healthz (no auth) ───────────────────────────────────────
        (HttpMethod::Get, "/healthz") => {
            HttpHandleResult::ok(b"{\"status\":\"ok\"}".to_vec())
        }

        // ── Readyz (monitoring+) ────────────────────────────────────
        (HttpMethod::Get, "/readyz") => {
            if let Some(ctx) = require_monitoring(http_req, base_ctx) {
                let _ = ctx; // auth passed
            } else {
                return monitoring_required_error(http_req);
            }
            let module_count = modules::module_count();
            let status = if module_count > 0 { "ready" } else { "not_ready" };
            let body = format!(
                "{{\"status\":\"{}\",\"modules\":{}}}",
                status, module_count
            );
            HttpHandleResult::ok(body.into_bytes())
        }

        // ── Status (monitoring+) ────────────────────────────────────
        (HttpMethod::Get, "/status") => {
            if let Some(ctx) = require_monitoring(http_req, base_ctx) {
                let _ = ctx;
            } else {
                return monitoring_required_error(http_req);
            }
            let statuses = modules::collect_module_statuses();
            let body = serde_json::to_vec(&statuses).unwrap_or_default();
            HttpHandleResult::ok(body)
        }

        // ── Metrics (monitoring+) ───────────────────────────────────
        (HttpMethod::Get, "/metrics") => {
            if let Some(ctx) = require_monitoring(http_req, base_ctx) {
                let _ = ctx;
            } else {
                return monitoring_required_error(http_req);
            }
            let mut metrics = enclave_os_common::protocol::EnclaveMetrics::default();
            modules::enrich_metrics(&mut metrics);
            let body = serde_json::to_vec(&metrics).unwrap_or_default();
            HttpHandleResult::ok(body)
        }

        // ── SetAttestationServers (manager) ─────────────────────────
        (HttpMethod::Put, "/attestation-servers") => {
            handle_set_attestation_servers(http_req, base_ctx)
        }

        // ── Trusted clock: config (manager) and floor poll (signed) ─
        (HttpMethod::Put, "/clock/config") => handle_clock_config(http_req),
        (HttpMethod::Post, "/clock/poll") => {
            let (status, body) = crate::trustedtime::handle_poll(&http_req.body);
            HttpHandleResult::json(status, body)
        }

        // ── Direct domains (crate::direct) ──────────────────────────
        // The owner-signed policy: the approval is the authority, so no
        // platform role. The status (manager): also drives issuance.
        #[cfg(feature = "wasm")]
        (HttpMethod::Put, path) if direct_app(path, "/policy").is_some() => {
            let app = direct_app(path, "/policy").unwrap_or_default();
            let (status, body) = crate::direct::handle_policy(&app, &http_req.body, verify_oidc_token);
            HttpHandleResult::json(status, body)
        }
        #[cfg(feature = "wasm")]
        (HttpMethod::Get, path) if direct_app(path, "/direct").is_some() => {
            match verify_auth_header(http_req) {
                Some(claims) if claims.has_manager() => {}
                _ => return HttpHandleResult::err(403, "manager role required"),
            }
            let app = direct_app(path, "/direct").unwrap_or_default();
            let (status, body) = crate::direct::handle_status(&app);
            HttpHandleResult::json(status, body)
        }

        // ── Data / module dispatch ──────────────────────────────────
        (HttpMethod::Post, "/data") => {
            handle_data_request_http(http_req, base_ctx)
        }

        // ── Shutdown (manager) ──────────────────────────────────────
        (HttpMethod::Post, "/shutdown") => {
            // Refused, not open, when no OIDC is configured (security sweep
            // 2026-12-01): without a role check anyone could stop the enclave.
            if crate::oidc_config().is_none() {
                return HttpHandleResult::err(403, "manager role required (no OIDC configured)");
            }
            match verify_auth_header(http_req) {
                Some(claims) if claims.has_manager() => {}
                _ => return HttpHandleResult::err(403, "manager role required"),
            }
            HttpHandleResult::shutdown()
        }

        // ── Connect-protocol RPC ────────────────────────────────────
        // POST /rpc/<app>/<function> — named-param call dispatched via WasmEnvelope.
        // GET  /rpc/<app>/schema    — fetch the app's WIT type schema.
        (method, path) if path.starts_with("/rpc/") => {
            handle_rpc_request(method, path, http_req, base_ctx)
        }

        // ── MCP-server HTTP shim ────────────────────────────────────
        // GET  /api/v1/mcp/tools           — list MCP tool manifest (single loaded app).
        // POST /api/v1/mcp/tools/<fn>      — invoke an MCP tool by name.
        //
        // Mirrors the public MCP-over-HTTP transport expected by
        // confidential-ai's `privasys_http` tool catalog. App is implicit:
        // the single loaded WASM app on this enclave.
        (method, path)
            if path == "/api/v1/mcp/tools"
                || path.starts_with("/api/v1/mcp/tools/") =>
        {
            handle_mcp_tools_request(method, path, http_req, base_ctx)
        }

        // ── FIDO2 endpoints ─────────────────────────────────────────
        // These routes wrap the body into the FIDO2 module's protocol
        // format and dispatch through the standard module pipeline.
        #[cfg(feature = "fido2")]
        (HttpMethod::Post, path) if path.starts_with("/fido2/") => {
            handle_fido2_request(path, http_req, base_ctx)
        }

        // ── Session-relay bootstrap (no auth required) ──────────────
        (HttpMethod::Post, "/__privasys/session-bootstrap") => {
            handle_session_bootstrap(http_req)
        }

        // ── Method mismatch on known paths ──────────────────────────
        (_, "/healthz") | (_, "/readyz") | (_, "/status") | (_, "/metrics")
        | (_, "/attestation-servers") | (_, "/data") | (_, "/shutdown")
        | (_, "/clock/config") | (_, "/clock/poll") => {
            HttpHandleResult::err(405, "method not allowed")
        }

        // ── Unknown path ────────────────────────────────────────────
        _ => HttpHandleResult::err(404, "not found"),
    }
}

/// Wrap [`handle_http_request`] with the browser→enclave session relay.
///
/// If the incoming request carries `Content-Type: application/privasys-sealed+cbor`
/// and `Authorization: PrivasysSession <id>`, decrypt the body, dispatch the
/// inner request, then seal the response. Otherwise dispatch the request as-is.
fn handle_http_request_with_session(
    http_req: &enclave_os_common::protocol::HttpRequest,
    base_ctx: &enclave_os_common::modules::RequestContext,
) -> HttpHandleResult {
    let is_sealed = http_req
        .content_type
        .as_deref()
        .map(|ct| ct.starts_with(crate::sessionrelay::SEALED_CONTENT_TYPE))
        .unwrap_or(false);

    if !is_sealed {
        // No plaintext app traffic through intermediaries: when the
        // platform gateway terminated the public TLS leg it marks the
        // request with `X-Privasys-Edge: terminate` (stripping any
        // client-supplied value first). Refuse plaintext requests on
        // that leg except for the bootstrap endpoint (JSON by design)
        // and operational/metadata endpoints. RA-TLS (splice) clients
        // terminate TLS here and never carry the marker.
        // A direct adopter name gets the same rule: TLS ended here, but the
        // client verified no attestation.
        if (http_req.edge_terminated || http_req.direct) && path_requires_sealed(&http_req.path) {
            return HttpHandleResult::err(403, "sealed-transport-required");
        }
        return handle_http_request(http_req, base_ctx);
    }

    let session_id = match http_req.privasys_session.as_deref() {
        Some(s) if !s.is_empty() => s,
        _ => return HttpHandleResult::err(401, "missing PrivasysSession"),
    };

    let now = match crate::trustedtime::now_secs() {
        Ok(t) => t,
        Err(_) => return HttpHandleResult::err(503, "no trusted time"),
    };
    let method_str = http_method_str(&http_req.method);

    // The session belongs to the app it was bootstrapped for: the host is the
    // gateway's, outside the seal, and must still name that app. A host that
    // names none is answered as an unknown session.
    let unknown = crate::sessionrelay::SessionError::UnknownSession;
    let Some((app, _)) = session_app(http_req) else {
        return HttpHandleResult::err(unknown.http_status(), unknown.as_str());
    };

    let plaintext = match crate::sessionrelay::open_request(
        session_id,
        &app,
        method_str,
        &http_req.path,
        &http_req.body,
        now,
    ) {
        Ok(v) => v,
        Err(e) => return HttpHandleResult::err(e.http_status(), e.as_str()),
    };

    // Build inner request with decrypted body and JSON Content-Type.
    let mut inner = http_req.clone();
    inner.body = plaintext;
    inner.content_type = Some("application/json".to_string());
    // Inner dispatch must NOT see the PrivasysSession token as auth.
    inner.privasys_session = None;

    let inner_result = if crate::session_identity::path_in_app(&inner.path, &app.name) {
        inner.session_app = Some(app.name);
        handle_http_request(&inner, base_ctx)
    } else {
        HttpHandleResult::err(403, "not a route of this session's app")
    };

    // Seal response body using the SAME (method, path) AD as the request.
    let sealed = match crate::sessionrelay::seal_response(
        session_id,
        method_str,
        &http_req.path,
        &inner_result.body,
        now,
    ) {
        Ok(v) => v,
        Err(e) => return HttpHandleResult::err(e.http_status(), e.as_str()),
    };

    HttpHandleResult {
        status: inner_result.status,
        body: sealed,
        shutdown: inner_result.shutdown,
        content_type: Some(crate::sessionrelay::SEALED_CONTENT_TYPE.to_string()),
        extra_headers: Vec::new(),
    }
}

/// The loaded app a request's `Host` names: its registered hostname or a
/// direct alias of it, as [`fido2_app_for_host`] finds it. With it, the digests
/// a voucher for it may carry, the app's workload digest first. `None` when the host names no loaded app.
#[cfg(feature = "wasm")]
fn session_app(
    http_req: &enclave_os_common::protocol::HttpRequest,
) -> Option<(crate::session_identity::SessionApp, Vec<[u8; 32]>)> {
    use enclave_os_common::oids::{APP_CODE_HASH_OID, APP_ID_OID, APP_KEY_SOURCE_OID};

    let host = crate::sni_limits::normalize_host_header(http_req.host.as_deref()?);
    let canonical = cert_store::cert_store().canonical_hostname(&host)?;
    let name = enclave_os_wasm::global()?.app_for_hostname(&canonical)?;
    // The values in the app's certificate, which are what the wallet reads.
    let cert = cert_store::cert_store().resolve(&canonical)?;
    let value = |oid: &[u64]| {
        cert.oid_extensions
            .iter()
            .find(|(o, _)| *o == oid)
            .map(|(_, v)| v.as_slice())
    };
    let code_hash: [u8; 32] = value(APP_CODE_HASH_OID)?.try_into().ok()?;
    let app_id = match value(APP_ID_OID) {
        Some(id) => Some(id.try_into().ok()?),
        None => None,
    };
    let key_source = core::str::from_utf8(value(APP_KEY_SOURCE_OID).unwrap_or_default()).ok()?;
    let digests = [
        crate::session_identity::workload_digest(&cert.merkle_root, &code_hash, key_source),
        crate::session_identity::workload_digest_null_image(&cert.merkle_root, &code_hash, key_source),
    ];
    let digests = digests.into_iter().flatten().collect();
    Some((crate::session_identity::SessionApp { name, app_id, code_hash }, digests))
}

/// Without the WASM runtime no host names an app, so there are no sealed
/// sessions.
#[cfg(not(feature = "wasm"))]
fn session_app(
    _http_req: &enclave_os_common::protocol::HttpRequest,
) -> Option<(crate::session_identity::SessionApp, Vec<[u8; 32]>)> {
    None
}

/// The app name in `/api/v1/apps/<name><suffix>`, the direct-domain routes.
#[cfg(feature = "wasm")]
fn direct_app(path: &str, suffix: &str) -> Option<String> {
    let name = path.strip_prefix("/api/v1/apps/")?.strip_suffix(suffix)?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    Some(name.to_string())
}

/// Paths that must be sealed when reached via a gateway-terminated leg.
/// Exempt: the session bootstrap (carries only signed voucher material
/// and public keys), operational probes, and well-known metadata.
fn path_requires_sealed(path: &str) -> bool {
    !matches!(
        path,
        "/__privasys/session-bootstrap"
            | "/__privasys/attest"
            | "/healthz"
            | "/readyz"
            | "/status"
            | "/metrics"
            | "/attestation-servers"
            | "/clock/config"
            | "/clock/poll"
    ) && !path.starts_with("/.well-known/")
}

fn http_method_str(m: &enclave_os_common::protocol::HttpMethod) -> &'static str {
    use enclave_os_common::protocol::HttpMethod;
    match m {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
    }
}

/// `POST /__privasys/session-bootstrap` — returns
/// `{"session_id":"...","enc_pub":"<base64url>","expires_at":<u64>,
///   "sub":"...","encauth_reject":"..."}` (`sub` only when an EncAuth voucher
/// was accepted, `encauth_reject` only when one was refused).
///
/// The session is for the app the `Host` names, under that app's identity key;
/// a host that names no loaded app is answered 404.
///
/// Request body: `{"sdk_pub":"<base64url SEC1 uncompressed P-256>",
/// "encauth": { ... }}` (`encauth` optional — silent rebind, crypto-
/// contract §8).
fn handle_session_bootstrap(
    http_req: &enclave_os_common::protocol::HttpRequest,
) -> HttpHandleResult {
    #[derive(serde::Deserialize)]
    struct Req {
        sdk_pub: String,
        #[serde(default)]
        encauth: Option<crate::encauth::EncAuthEnvelope>,
    }
    let req: Req = match serde_json::from_slice(&http_req.body) {
        Ok(v) => v,
        Err(_) => return HttpHandleResult::err(400, "invalid bootstrap body"),
    };
    let sdk_pub = match crate::sessionrelay::b64_decode(&req.sdk_pub) {
        Some(v) => v,
        None => return HttpHandleResult::err(400, "invalid sdk_pub base64"),
    };
    let now = match crate::trustedtime::now_secs() {
        Ok(t) => t,
        Err(_) => return HttpHandleResult::err(503, "no trusted time"),
    };

    let Some((app, digests)) = session_app(http_req) else {
        return HttpHandleResult::err(404, "unknown host");
    };
    let identity = match crate::sessionrelay::identity_for(&app, digests.first()) {
        Ok(i) => i,
        Err(e) => return HttpHandleResult::err(e.http_status(), e.as_str()),
    };

    // Optional silent rebind. On verify failure we fall through to the
    // legacy anonymous bootstrap with a diagnostic header (mirroring
    // the Go middleware) so the SDK knows to trigger a wallet ceremony.
    let mut sub: Option<String> = None;
    let mut reject: Option<&'static str> = None;
    if let Some(env) = req.encauth.as_ref() {
        // Rate-limit voucher-backed attempts per sid BEFORE the
        // signature checks (failed attempts are the abuse vector; a
        // forged sid only throttles the forger's own bucket).
        if let Some(sid) = crate::encauth::encauth_sid(env) {
            if !crate::encauth::allow_rebind(&sid, now) {
                return HttpHandleResult::err(429, "encauth rate-limited")
                    .with_header(crate::encauth::ENCAUTH_REJECT_HEADER, "rate-limited");
            }
        }
        match verify_encauth_request(env, &identity.pub_sec1, &digests, now) {
            Ok(payload) => sub = Some(payload.sub),
            Err(e) => reject = Some(e),
        }
    }

    let bs = match crate::sessionrelay::bootstrap(&sdk_pub, &app, &identity, now) {
        Ok(b) => b,
        Err(e) => return HttpHandleResult::err(e.http_status(), e.as_str()),
    };
    let mut body = serde_json::json!({
        "session_id": bs.session_id,
        "enc_pub": crate::sessionrelay::b64url_encode(&bs.enc_pub),
        "expires_at": bs.expires_at,
    });
    if let Some(s) = sub {
        body["sub"] = s.into();
    }
    // The stable reason is in the body too: the gateway's CORS may hide the
    // headers from the page.
    if let Some(err) = reject {
        body["encauth_reject"] = crate::encauth::reject_reason(err).into();
    }
    let mut result = HttpHandleResult::ok(body.to_string().into_bytes());
    if let Some(err) = reject {
        result = result
            .with_header(crate::encauth::ENCAUTH_REJECT_HEADER, err)
            .with_header(crate::encauth::REASON_HEADER, crate::encauth::reject_reason(err));
    }
    result
}

/// Verify an EncAuth voucher against the IdP's JWKS and the identity key and
/// workload digest of the app the bootstrap is for.
///
/// The trusted IdP keys come over egress HTTPS (WebPKI roots) from the
/// identity provider compiled into this build (platform_profile, whose
/// audience is chosen at the first start and pinned in the sealed config):
/// the same trust path JWT verification uses. Without the `wasm`/egress
/// feature there is no trusted key source and the voucher is rejected: unlike the JWT
/// fallback (which only gates role checks), accepting an unverified
/// voucher would mint an authenticated session.
fn verify_encauth_request(
    env: &crate::encauth::EncAuthEnvelope,
    enc_pub: &[u8; 65],
    workload_digests: &[[u8; 32]],
    now: u64,
) -> Result<crate::encauth::EncAuthPayload, &'static str> {
    #[cfg(feature = "wasm")]
    {
        let config = crate::oidc_config().ok_or("oidc not configured")?;
        let keys = enclave_os_wasm::jwks_fetcher::idp_ec_p256_keys(
            &config.issuer,
            &config.jwks_uri,
        )
        .map_err(|_| "idp jwks unavailable")?;
        crate::encauth::verify_encauth(env, &keys, enc_pub, workload_digests, None, now)
    }
    #[cfg(not(feature = "wasm"))]
    {
        let _ = (env, enc_pub, workload_digests, now);
        Err("no trusted idp key source (egress disabled)")
    }
}

/// Verify the `Authorization: Bearer` header and return OIDC claims.
fn verify_auth_header(
    http_req: &enclave_os_common::protocol::HttpRequest,
) -> Option<enclave_os_common::oidc::OidcClaims> {
    let token = http_req.authorization.as_deref()?;
    verify_oidc_token(token).ok()
}

/// The `iss` a JWT's payload claims, read WITHOUT verifying anything. Used
/// only to choose whether the core refuses a failed token (its own provider's)
/// or passes it on for a module to verify (another provider's): never to
/// trust a claim. `None` when the token is not a readable JWT.
fn unverified_issuer(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = crate::sessionrelay::b64_decode(payload)?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("iss")?.as_str().map(|s| s.to_string())
}

/// Check monitoring role requirement.  Returns `Some(claims)` if auth
/// passes (or OIDC is not configured), `None` if auth fails.
fn require_monitoring(
    http_req: &enclave_os_common::protocol::HttpRequest,
    _base_ctx: &enclave_os_common::modules::RequestContext,
) -> Option<Option<enclave_os_common::oidc::OidcClaims>> {
    if crate::oidc_config().is_none() {
        return Some(None); // OIDC not configured, no auth needed
    }
    match verify_auth_header(http_req) {
        Some(claims) if claims.has_monitoring() => Some(Some(claims)),
        _ => None,
    }
}

fn monitoring_required_error(
    http_req: &enclave_os_common::protocol::HttpRequest,
) -> HttpHandleResult {
    if http_req.authorization.is_none() {
        HttpHandleResult::err(401, "authorization required")
    } else {
        HttpHandleResult::err(403, "monitoring role required")
    }
}

/// Whether a presented client leaf carries the workload app-id extension
/// (OID 1.3.6.1.4.1.65230.4.1), i.e. claims to be a fleet-minted enclave
/// identity that must be backed by evidence on this connection.
fn leaf_claims_enclave_identity(der: &[u8]) -> bool {
    use x509_parser::prelude::*;
    match X509Certificate::from_der(der) {
        Ok((_, cert)) => cert
            .extensions()
            .iter()
            .any(|e| e.oid.to_id_string() == enclave_os_common::oids::APP_ID_OID_STR),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
//  SetAttestationServers handler (HTTP)
// ---------------------------------------------------------------------------

/// Handle `PUT /attestation-servers`.
///
/// Request body: `{"servers": [{"url": "...", "token": "...", ...}, ...]}`.
fn handle_set_attestation_servers(
    http_req: &enclave_os_common::protocol::HttpRequest,
    _base_ctx: &enclave_os_common::modules::RequestContext,
) -> HttpHandleResult {
    // Manager role; refused, not open, when no OIDC is configured (security
    // sweep 2026-12-01): the servers set here decide which quotes pass.
    let raw_auth_token = http_req.authorization.clone();
    if crate::oidc_config().is_none() {
        return HttpHandleResult::err(403, "manager role required (no OIDC configured)");
    }
    match verify_auth_header(http_req) {
        Some(claims) if claims.has_manager() => {}
        _ => return HttpHandleResult::err(403, "manager role required"),
    }

    // Parse request body
    #[derive(serde::Deserialize)]
    struct SetAttestationServersRequest {
        servers: Vec<enclave_os_common::protocol::AttestationServer>,
    }

    let parsed: SetAttestationServersRequest = match serde_json::from_slice(&http_req.body) {
        Ok(p) => p,
        Err(e) => {
            return HttpHandleResult::err(
                400,
                &format!("invalid request body: {e}"),
            );
        }
    };

    let servers = parsed.servers;

    let (count, hash) = enclave_os_common::attestation_servers::set(servers);

    let hash_hex = hash
        .map(|h| enclave_os_common::hex::hex_encode(&h))
        .unwrap_or_default();
    let body = format!(
        "{{\"server_count\":{},\"hash\":\"{}\"}}",
        count, hash_hex
    );
    HttpHandleResult::ok(body.into_bytes())
}

// ---------------------------------------------------------------------------
//  Trusted clock config handler (HTTP)
// ---------------------------------------------------------------------------

/// Handle `PUT /clock/config` (management-service, manager role).
///
/// Body: `{"enclave_id", "monitor_key", "monitor_key_id", "incident_url",
/// "config_version"}`. Sealed with the clock floor; only a higher
/// `config_version` replaces the config, the current one again is a
/// successful no-op.
fn handle_clock_config(
    http_req: &enclave_os_common::protocol::HttpRequest,
) -> HttpHandleResult {
    // Always the manager role. Unlike the other manager-only core routes
    // this one is refused, not open, when no OIDC is configured: it sets
    // the key every monitor poll and receipt is checked against.
    if crate::oidc_config().is_none() {
        return HttpHandleResult::err(403, "manager role required (no OIDC configured)");
    }
    match verify_auth_header(http_req) {
        Some(claims) if claims.has_manager() => {}
        _ => return HttpHandleResult::err(403, "manager role required"),
    }
    let (status, body) = crate::trustedtime::handle_config(&http_req.body);
    HttpHandleResult::json(status, body)
}

// ---------------------------------------------------------------------------
//  FIDO2 request handling
// ---------------------------------------------------------------------------

/// Handle `POST /fido2/*` — FIDO2/WebAuthn ceremony endpoints.
///
/// No OIDC auth required — the FIDO2 ceremony IS the authentication.
/// The body is forwarded as `Request::Data` to the module pipeline.
///
/// Supported paths:
///   POST /fido2/register/begin
///   POST /fido2/register/complete
///   POST /fido2/authenticate/begin
///   POST /fido2/authenticate/complete
#[cfg(feature = "fido2")]
fn handle_fido2_request(
    path: &str,
    http_req: &enclave_os_common::protocol::HttpRequest,
    base_ctx: &enclave_os_common::modules::RequestContext,
) -> HttpHandleResult {
    use enclave_os_common::protocol::Request;

    // Split path from query string (e.g. "/fido2/register/begin?session_id=x")
    let (base_path, query_string) = match path.find('?') {
        Some(pos) => (&path[..pos], Some(&path[pos + 1..])),
        None => (path, None),
    };

    // Validate the base path (without query parameters)
    match base_path {
        "/fido2/register/begin"
        | "/fido2/register/complete"
        | "/fido2/authenticate/begin"
        | "/fido2/authenticate/complete" => {}
        _ => return HttpHandleResult::err(404, "unknown FIDO2 endpoint"),
    }

    // FIDO2 does not use OIDC auth — the ceremony authenticates the session.
    // We still check for session tokens (for browser connections using
    // previously issued tokens).
    // The app the request's Host names: session tokens issued here are bound
    // to it, and a token presented here must have been issued for it.
    let app_name = fido2_app_for_host(http_req);
    let mut fido2_user = None;
    let oidc_claims = if let Some(ref auth) = http_req.authorization {
        // Check if it's a FIDO2 session token (hex, 64 chars)
        if auth.len() == 64 && auth.chars().all(|c| c.is_ascii_hexdigit()) {
            // This is a FIDO2 session token — validate it
            let now = match crate::trustedtime::now_secs() {
                Ok(t) => t,
                Err(_) => return HttpHandleResult::err(503, "no trusted time"),
            };
            // With no app named, a token can vouch for no one here: it is
            // left unused rather than refused.
            let valid = match app_name.as_deref() {
                Some(app) => enclave_os_fido2::sessions::validate_token_for_app(auth, now, app).map(Some),
                None => Ok(None),
            };
            match valid {
                Ok(None) => None,
                Ok(Some(entry)) => {
                    fido2_user = Some(entry.user_handle);
                    None // Token valid — no OIDC claims needed
                }
                Err(_) => return HttpHandleResult::err(401, "invalid session token"),
            }
        } else if crate::oidc_config().is_some() {
            // Try as OIDC token
            verify_auth_header(http_req)
        } else {
            None
        }
    } else {
        None
    };

    let ctx = enclave_os_common::modules::RequestContext {
        peer_cert_der: base_ctx.peer_cert_der.clone(),
        peer_evidence: base_ctx.peer_evidence.clone(),
        attestation: base_ctx.attestation.clone(),
        oidc_claims,
        fido2_user,
        app_name,
        bearer: None,
    };

    // Inject the endpoint path as the serde `"type"` discriminator so
    // the FIDO2 module can dispatch without seeing HTTP details.
    // "/fido2/register/begin" → type = "register/begin"
    let route = &base_path["/fido2/".len()..]; // "register/begin" etc.

    // Helper: inject query-string parameters into a serde_json::Map.
    // Maps known snake_case query param names to the camelCase field
    // names expected by `Fido2Request` serde renames.
    let inject_query_params = |map: &mut serde_json::Map<String, serde_json::Value>| {
        if let Some(qs) = query_string {
            for pair in qs.split('&') {
                if let Some((key, value)) = pair.split_once('=') {
                    // Simple percent-decode: only `%XX` sequences used by
                    // encodeURIComponent on base64url / UUID values.
                    let decoded: String = {
                        let mut out = String::with_capacity(value.len());
                        let mut chars = value.as_bytes().iter();
                        while let Some(&b) = chars.next() {
                            if b == b'%' {
                                if let (Some(&h), Some(&l)) = (chars.next(), chars.next()) {
                                    let hi = (h as char).to_digit(16).unwrap_or(0) as u8;
                                    let lo = (l as char).to_digit(16).unwrap_or(0) as u8;
                                    out.push((hi << 4 | lo) as char);
                                }
                            } else {
                                out.push(b as char);
                            }
                        }
                        out
                    };
                    // Map snake_case query params → camelCase JSON field names
                    let json_key = match key {
                        "session_id" => "sessionId",
                        _ => key,
                    };
                    // Don't overwrite values already present in the body.
                    map.entry(json_key)
                        .or_insert(serde_json::Value::String(decoded));
                }
            }
        }
    };

    let body = match serde_json::from_slice::<serde_json::Value>(&http_req.body) {
        Ok(serde_json::Value::Object(mut map)) => {
            map.insert("type".into(), serde_json::Value::String(route.into()));
            inject_query_params(&mut map);
            serde_json::to_vec(&map).unwrap_or_else(|_| http_req.body.clone())
        }
        _ => {
            // Empty body (e.g. authenticate/begin with no args) — create
            // a minimal JSON object with just the type discriminator.
            let mut map = serde_json::Map::new();
            map.insert("type".into(), serde_json::Value::String(route.into()));
            inject_query_params(&mut map);
            serde_json::to_vec(&map).unwrap_or_else(|_| http_req.body.clone())
        }
    };

    let req = Request::Data(body);
    dispatch_and_respond(req, &ctx)
}

// ---------------------------------------------------------------------------
//  Data request handling (HTTP)
// ---------------------------------------------------------------------------

/// Handle `POST /data` — module dispatch.
///
/// Auth comes from the `Authorization: Bearer` header (not from the body).
/// The HTTP body is passed directly to the module as `Request::Data(body)`.
fn handle_data_request_http(
    http_req: &enclave_os_common::protocol::HttpRequest,
    base_ctx: &enclave_os_common::modules::RequestContext,
) -> HttpHandleResult {
    use enclave_os_common::protocol::{Request, Response};

    // Extract auth from the Authorization header. A token of the default
    // provider that fails is refused here, as before. A token naming another
    // issuer is passed on unverified (`bearer`, no claims): a module that names
    // its own providers (the vault, per key, wire formats §15.3) verifies it
    // itself, and every other module sees an unauthenticated request.
    let oidc_claims = if let Some(config) = crate::oidc_config() {
        match verify_auth_header(http_req) {
            Some(claims) => Some(claims),
            None => match http_req.authorization.as_deref() {
                None => None,
                Some(token) => match unverified_issuer(token) {
                    Some(iss) if iss != config.issuer => None,
                    _ => return HttpHandleResult::err(401, "invalid or expired token"),
                },
            },
        }
    } else {
        None
    };

    let ctx = enclave_os_common::modules::RequestContext {
        peer_cert_der: base_ctx.peer_cert_der.clone(),
        peer_evidence: base_ctx.peer_evidence.clone(),
        attestation: base_ctx.attestation.clone(),
        oidc_claims,
        fido2_user: None,
        app_name: None,
        bearer: http_req.authorization.clone(),
    };

    let req = Request::Data(http_req.body.clone());

    if let Some(resp) = modules::dispatch(&req, &ctx) {
        match resp {
            Response::Data(data) => HttpHandleResult::ok(data),
            Response::Error(msg) => HttpHandleResult {
                status: 400,
                body: msg,
                shutdown: false,
                content_type: None,
                extra_headers: Vec::new(),
            },
            Response::Ok => HttpHandleResult::ok(b"{}".to_vec()),
            other => {
                // Serialize any other response variant as JSON
                HttpHandleResult::ok(
                    serde_json::to_vec(&other).unwrap_or_default(),
                )
            }
        }
    } else if let Request::Data(inner) = req {
        // Fallback: echo Data back if no module handled it
        enclave_log_info!(
            "No module handled POST /data ({} bytes body), echoing back",
            inner.len()
        );
        HttpHandleResult::ok(inner)
    } else {
        HttpHandleResult::err(500, "unhandled request")
    }
}

// ---------------------------------------------------------------------------
//  Connect-protocol RPC handler
// ---------------------------------------------------------------------------

/// Handle `/rpc/<app>/<function>` (POST) and `/rpc/<app>/schema` (GET).
///
/// Constructs a [`WasmEnvelope`] with a `connect_call` or `wasm_schema`
/// field and dispatches it via `modules::dispatch` — reusing the existing
/// WASM module handler pipeline (auth, fuel metering, etc.).
fn handle_rpc_request(
    method: &enclave_os_common::protocol::HttpMethod,
    path: &str,
    http_req: &enclave_os_common::protocol::HttpRequest,
    base_ctx: &enclave_os_common::modules::RequestContext,
) -> HttpHandleResult {
    use enclave_os_common::protocol::{HttpMethod, Request};

    // Parse path: /rpc/<app>/<function_or_schema>
    let rest = &path[5..]; // strip "/rpc/"
    let parts: Vec<&str> = rest.splitn(2, '/').collect();
    if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
        return HttpHandleResult::err(400, "expected /rpc/<app>/<function>");
    }
    let app_name = parts[0];
    let tail = parts[1];

    // Build OIDC claims from auth header (same as /data).
    let oidc_claims = if crate::oidc_config().is_some() {
        match verify_auth_header(http_req) {
            Some(claims) => Some(claims),
            None if http_req.authorization.is_some() => {
                return HttpHandleResult::err(401, "invalid or expired token");
            }
            None => None,
        }
    } else {
        None
    };

    let ctx = enclave_os_common::modules::RequestContext {
        peer_cert_der: base_ctx.peer_cert_der.clone(),
        peer_evidence: base_ctx.peer_evidence.clone(),
        attestation: base_ctx.attestation.clone(),
        oidc_claims,
        fido2_user: None,
        app_name: None,
        bearer: None,
    };

    // GET /rpc/<app>/schema → wasm_schema envelope
    if *method == HttpMethod::Get && tail == "schema" {
        // Pass app_auth from X-App-Auth header so app-level permissions
        // can gate schema access using the app developer's OIDC provider.
        let app_auth = http_req.app_auth.as_deref();
        let envelope = serde_json::json!({
            "wasm_schema": { "app": app_name, "app_auth": app_auth }
        });
        let body = serde_json::to_vec(&envelope).unwrap_or_default();
        let req = Request::Data(body);
        return dispatch_and_respond(req, &ctx);
    }

    // POST /rpc/<app>/<function> → connect_call envelope
    if *method != HttpMethod::Post {
        return HttpHandleResult::err(405, "POST required for /rpc/<app>/<function>");
    }

    // Parse the request body as a JSON object (the named params).
    let body_value: serde_json::Value = if http_req.body.is_empty() {
        serde_json::Value::Object(serde_json::Map::new())
    } else {
        match serde_json::from_slice(&http_req.body) {
            Ok(v) => v,
            Err(e) => {
                return HttpHandleResult::err(
                    400,
                    &format!("invalid JSON body: {e}"),
                );
            }
        }
    };

    // Build app_auth from the body's "app_auth" field if present.
    let app_auth = body_value.get("app_auth")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    // Price consent (`x-privasys.price`). The runtime refuses a priced call
    // unless this matches the measured price exactly, so it has to survive the
    // hop from however the caller arrived: the `X-Billing-Approved` header
    // (what a browser on a sealed session sends) wins, with a body field as the
    // fallback for callers that cannot set headers. Without this the only way
    // to approve a priced call was the control-plane proxy, which meant a
    // direct or sealed caller 402'd with no way to consent.
    let billing_approved = http_req.billing_approved.clone().or_else(|| {
        body_value.get("billing_approved")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    });

    // Remove the transport-only fields so they don't pollute the params.
    let params_body = if let serde_json::Value::Object(mut map) = body_value {
        map.remove("app_auth");
        map.remove("billing_approved");
        serde_json::Value::Object(map)
    } else {
        body_value
    };

    let envelope = serde_json::json!({
        "connect_call": {
            "app": app_name,
            "function": tail,
            "body": params_body,
            "app_auth": app_auth,
            "billing_approved": billing_approved,
        }
    });
    let body = serde_json::to_vec(&envelope).unwrap_or_default();
    let req = Request::Data(body);
    dispatch_and_respond(req, &ctx)
}

// ---------------------------------------------------------------------------
//  MCP-over-HTTP shim
// ---------------------------------------------------------------------------

/// Handle `GET /api/v1/mcp/tools` and `POST /api/v1/mcp/tools/<function>`.
///
/// Adapts the public MCP-over-HTTP transport (expected by external clients
/// such as confidential-ai's `privasys_http` catalog) onto the existing
/// WasmEnvelope dispatch pipeline:
///
/// - `GET /api/v1/mcp/tools`      → `mcp_tools` envelope (single-app enclave).
/// - `POST /api/v1/mcp/tools/<fn>` → `connect_call` envelope with named params.
///
/// The single loaded app is resolved inside the WASM module so callers don't
/// need to know the app name. The MCP-spec `inputSchema` field is rewritten
/// to snake-case `input_schema` to match the public MCP HTTP contract.
/// The loaded app a FIDO2 request's `Host` names: its registered hostname or
/// a direct alias of it, compared case-insensitively. `None` when the host
/// names no loaded app.
#[cfg(feature = "fido2")]
fn fido2_app_for_host(http_req: &enclave_os_common::protocol::HttpRequest) -> Option<String> {
    let host = crate::sni_limits::normalize_host_header(http_req.host.as_deref()?);
    let canonical = cert_store::cert_store().canonical_hostname(&host)?;
    #[cfg(feature = "wasm")]
    {
        enclave_os_wasm::global()?.app_for_hostname(&canonical)
    }
    #[cfg(not(feature = "wasm"))]
    {
        let _ = canonical;
        None
    }
}

/// The target app of a route that names none: the app of the sealed session
/// that carried the request, else the one the Host header names. The platform
/// gateway routes `<app>.apps-<env>.privasys.org` to this enclave, so the
/// first DNS label is the app. Returns "" when there is no usable Host
/// (e.g. a bare-IP or localhost probe), which makes `resolve_app` fall back
/// to the single-loaded-app behaviour — so single-app enclaves keep working
/// with no Host, while multi-app enclaves disambiguate correctly.
fn app_from_host(http_req: &enclave_os_common::protocol::HttpRequest) -> String {
    if let Some(app) = &http_req.session_app {
        return app.clone();
    }
    match &http_req.host {
        Some(h) => {
            let label = h.split('.').next().unwrap_or("");
            if label.is_empty() || label == "localhost" {
                String::new()
            } else {
                label.to_string()
            }
        }
        None => String::new(),
    }
}

fn handle_mcp_tools_request(
    method: &enclave_os_common::protocol::HttpMethod,
    path: &str,
    http_req: &enclave_os_common::protocol::HttpRequest,
    base_ctx: &enclave_os_common::modules::RequestContext,
) -> HttpHandleResult {
    use enclave_os_common::protocol::{HttpMethod, Request};

    // Build OIDC claims from auth header (same pattern as /data and /rpc/).
    let oidc_claims = if crate::oidc_config().is_some() {
        match verify_auth_header(http_req) {
            Some(claims) => Some(claims),
            None if http_req.authorization.is_some() => {
                return HttpHandleResult::err(401, "invalid or expired token");
            }
            None => None,
        }
    } else {
        None
    };

    let ctx = enclave_os_common::modules::RequestContext {
        peer_cert_der: base_ctx.peer_cert_der.clone(),
        peer_evidence: base_ctx.peer_evidence.clone(),
        attestation: base_ctx.attestation.clone(),
        oidc_claims,
        fido2_user: None,
        app_name: None,
        bearer: None,
    };

    const PREFIX: &str = "/api/v1/mcp/tools";
    let rest = &path[PREFIX.len()..];

    // GET /api/v1/mcp/tools → list manifest.
    if rest.is_empty() || rest == "/" {
        if *method != HttpMethod::Get {
            return HttpHandleResult::err(405, "GET required for /api/v1/mcp/tools");
        }
        let envelope = serde_json::json!({
            "mcp_tools": {
                "app": app_from_host(http_req),
                "app_auth": http_req.app_auth,
            }
        });
        let body = serde_json::to_vec(&envelope).unwrap_or_default();
        let result = dispatch_and_respond(Request::Data(body), &ctx);
        return transform_mcp_tools_response(result);
    }

    // POST /api/v1/mcp/tools/<fn> → call.
    if !rest.starts_with('/') {
        return HttpHandleResult::err(404, "not found");
    }
    let fn_name = &rest[1..];
    if fn_name.is_empty() || fn_name.contains('/') {
        return HttpHandleResult::err(400, "expected /api/v1/mcp/tools/<function>");
    }
    if *method != HttpMethod::Post {
        return HttpHandleResult::err(
            405,
            "POST required for /api/v1/mcp/tools/<function>",
        );
    }

    let body_value: serde_json::Value = if http_req.body.is_empty() {
        serde_json::Value::Object(serde_json::Map::new())
    } else {
        match serde_json::from_slice(&http_req.body) {
            Ok(v) => v,
            Err(e) => {
                return HttpHandleResult::err(
                    400,
                    &format!("invalid JSON body: {e}"),
                );
            }
        }
    };

    // Allow an inline `app_auth` field on the body just like /rpc/.
    let (params_body, app_auth) = match body_value {
        serde_json::Value::Object(mut map) => {
            let auth = map
                .remove("app_auth")
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .or_else(|| http_req.app_auth.clone());
            (serde_json::Value::Object(map), auth)
        }
        other => (other, http_req.app_auth.clone()),
    };

    let envelope = serde_json::json!({
        "connect_call": {
            "app": app_from_host(http_req),
            "function": fn_name,
            "body": params_body,
            "app_auth": app_auth,
        }
    });
    let body = serde_json::to_vec(&envelope).unwrap_or_default();
    let result = dispatch_and_respond(Request::Data(body), &ctx);
    transform_mcp_call_response(result)
}

/// Reshape a `WasmManagementResult::McpTools` JSON envelope into the
/// public MCP HTTP transport contract used by confidential-ai:
///
/// ```json
/// {"tools": [{"name": "...", "description": "...", "input_schema": {...}}]}
/// ```
///
/// On error or non-OK statuses, returns a 400 with `{"error": "<msg>"}`.
fn transform_mcp_tools_response(result: HttpHandleResult) -> HttpHandleResult {
    if result.status != 200 {
        return result;
    }
    let parsed: serde_json::Value = match serde_json::from_slice(&result.body) {
        Ok(v) => v,
        Err(_) => return result,
    };
    match parsed.get("status").and_then(|s| s.as_str()) {
        Some("mcp_tools") => {
            let tools = parsed
                .get("manifest")
                .and_then(|m| m.get("tools"))
                .and_then(|t| t.as_array())
                .cloned()
                .unwrap_or_default();
            let transformed: Vec<serde_json::Value> = tools
                .into_iter()
                .map(|t| {
                    let mut obj = serde_json::Map::new();
                    if let Some(name) = t.get("name") {
                        obj.insert("name".to_string(), name.clone());
                    }
                    if let Some(desc) = t.get("description") {
                        if !desc.is_null() {
                            obj.insert("description".to_string(), desc.clone());
                        }
                    }
                    // McpTool serialises `input_schema` as `inputSchema`
                    // (MCP-spec). Rewrite to snake-case for the HTTP contract.
                    if let Some(schema) = t
                        .get("inputSchema")
                        .or_else(|| t.get("input_schema"))
                    {
                        obj.insert("input_schema".to_string(), schema.clone());
                    }
                    serde_json::Value::Object(obj)
                })
                .collect();
            let out = serde_json::json!({ "tools": transformed });
            HttpHandleResult::ok(serde_json::to_vec(&out).unwrap_or_default())
        }
        Some("error") | Some("not_found") => {
            let msg = parsed
                .get("message")
                .and_then(|s| s.as_str())
                .or_else(|| parsed.get("name").and_then(|s| s.as_str()))
                .unwrap_or("error");
            HttpHandleResult {
                status: 400,
                body: serde_json::to_vec(&serde_json::json!({"error": msg}))
                    .unwrap_or_default(),
                shutdown: false,
                content_type: None,
                extra_headers: Vec::new(),
            }
        }
        _ => result,
    }
}

/// Reshape a `WasmResult` JSON envelope into the bare return value(s)
/// expected by the MCP HTTP transport.
///
/// - `{"status":"ok","returns":[{"type":"...","value": V}]}` → `V`.
/// - Empty returns → `{}`.
/// - Multiple returns → array of `value` fields.
/// - `{"status":"error","message": M}` → 400 with `{"error": M}`.
fn transform_mcp_call_response(result: HttpHandleResult) -> HttpHandleResult {
    if result.status != 200 {
        return result;
    }
    let parsed: serde_json::Value = match serde_json::from_slice(&result.body) {
        Ok(v) => v,
        Err(_) => return result,
    };
    match parsed.get("status").and_then(|s| s.as_str()) {
        Some("ok") => {
            let returns = parsed
                .get("returns")
                .and_then(|r| r.as_array())
                .cloned()
                .unwrap_or_default();
            let value = match returns.len() {
                0 => serde_json::json!({}),
                1 => returns[0]
                    .get("value")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
                _ => serde_json::Value::Array(
                    returns
                        .into_iter()
                        .map(|r| {
                            r.get("value")
                                .cloned()
                                .unwrap_or(serde_json::Value::Null)
                        })
                        .collect(),
                ),
            };
            HttpHandleResult::ok(serde_json::to_vec(&value).unwrap_or_default())
        }
        Some("error") => {
            let msg = parsed
                .get("message")
                .and_then(|s| s.as_str())
                .unwrap_or("error");
            HttpHandleResult {
                status: 400,
                body: serde_json::to_vec(&serde_json::json!({"error": msg}))
                    .unwrap_or_default(),
                shutdown: false,
                content_type: None,
                extra_headers: Vec::new(),
            }
        }
        _ => result,
    }
}

/// Dispatch a `Request::Data` to modules and convert to `HttpHandleResult`.
fn dispatch_and_respond(
    req: enclave_os_common::protocol::Request,
    ctx: &enclave_os_common::modules::RequestContext,
) -> HttpHandleResult {
    use enclave_os_common::protocol::Response;

    if let Some(resp) = modules::dispatch(&req, ctx) {
        match resp {
            Response::Data(data) => HttpHandleResult::ok(data),
            Response::Error(msg) => HttpHandleResult {
                status: 400,
                body: msg,
                shutdown: false,
                content_type: None,
                extra_headers: Vec::new(),
            },
            Response::Ok => HttpHandleResult::ok(b"{}".to_vec()),
            other => HttpHandleResult::ok(
                serde_json::to_vec(&other).unwrap_or_default(),
            ),
        }
    } else {
        HttpHandleResult::err(404, "no module handled the request")
    }
}

/// Verify an OIDC bearer token against the global OIDC configuration.
///
/// Requires the `egress` feature, which carries the JWKS fetcher: full ES256
/// signature verification with automatic key discovery and caching. The
/// `alg:none` algorithm is explicitly rejected. Every composition that
/// authenticates users enables egress (`vault` and `wasm` both pull it in).
///
/// Without egress there is no trusted key source, so a token cannot be
/// verified and is refused — see the `cfg(not(egress))` definition below.
/// RA-TLS authenticates the channel, not the bearer: it does not establish
/// that the party presenting a token is its subject, so it is not a substitute
/// for checking the signature.
#[cfg(feature = "egress")]
fn verify_oidc_token(token: &str) -> Result<enclave_os_common::oidc::OidcClaims, String> {
    let config = crate::oidc_config()
        .ok_or_else(|| "OIDC not configured".to_string())?;

    // ── Signature verification + payload decode ──────────────────────
    let claims: serde_json::Value = enclave_os_egress::jwks::verify_jwt_signature(
        token,
        &config.issuer,
        &config.jwks_uri,
    )?;

    // Validate issuer
    let iss = claims.get("iss")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "JWT missing 'iss' claim".to_string())?;
    if iss != config.issuer {
        return Err(format!("JWT issuer '{}' != expected '{}'", iss, config.issuer));
    }

    // Validate audience
    let aud_ok = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => s == &config.audience,
        Some(serde_json::Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(&config.audience)),
        _ => false,
    };
    if !aud_ok {
        return Err(format!("JWT audience does not contain '{}'", config.audience));
    }

    // Validate expiry. `exp` is REQUIRED: the check used to be skipped
    // entirely for a token that carried none, which left the token valid for
    // as long as the signing key was. A clock failure is likewise fatal --
    // defaulting `now` to 0 made every token look unexpired.
    let now = enclave_os_common::ocall::get_current_time()
        .map_err(|_| "cannot validate token lifetime: no trusted time".to_string())?;
    let exp = claims
        .get("exp")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "JWT missing 'exp' claim".to_string())?;
    if now > exp {
        return Err("JWT token expired".into());
    }
    // `nbf` is optional, but honoured when present.
    if let Some(nbf) = claims.get("nbf").and_then(|v| v.as_u64()) {
        if now < nbf {
            return Err("JWT not yet valid".into());
        }
    }

    // Extract subject
    let sub = claims.get("sub")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // Extract roles
    let roles = enclave_os_common::oidc::extract_roles(&claims, config);

    // Step-up claims (amr/acr/iat + the operation-binding exp/vault_op/nonce)
    // for conditions like the vault's OidcStepUp.
    let amr = enclave_os_common::oidc::extract_amr(&claims);
    let acr = claims
        .get("acr")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let iat = claims.get("iat").and_then(|v| v.as_u64()).unwrap_or(0);
    // `exp` is the value validated above; it is required, so there is no
    // absent case to default here.
    let vault_op = claims
        .get("vault_op")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let nonce = claims
        .get("nonce")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let mut oc = enclave_os_common::oidc::OidcClaims::from_raw(sub, roles, config)
        .with_step_up(amr, acr, iat);
    oc.exp = exp;
    oc.vault_op = vault_op;
    oc.nonce = nonce;
    Ok(oc)
}

/// Refuse every bearer when the build has no trusted key source.
///
/// Egress carries the JWKS fetcher, so without it there is no way to check a
/// token's signature. Decoding the payload and reading `iss`/`aud`/`exp` from
/// it would constrain only what the presenter chose to write, which is not
/// authentication. This mirrors the same refusal on the encauth path.
#[cfg(not(feature = "egress"))]
fn verify_oidc_token(_token: &str) -> Result<enclave_os_common::oidc::OidcClaims, String> {
    Err("no trusted idp key source (egress disabled)".into())
}

// ---------------------------------------------------------------------------
//  RA-TLS v2 evidence endpoint (POST /__privasys/attest)
// ---------------------------------------------------------------------------

/// How long a rotated leaf key stays answerable after its successor exists.
const PREVIOUS_KEY_RETENTION_SECS: u64 = 15 * 60;

impl IngressServer {
    /// The leaf key of an SNI, rotated at its 24-hour lifetime; rotated keys
    /// stay answerable for 15 minutes so a client that received the old leaf
    /// just before a rotation can still be served.
    /// `sni` is a cache key from `sni_limits::cache_key`, never a raw name.
    fn leaf_key_for(&mut self, sni: &str, now: u64) -> Result<LeafKey, String> {
        // Retired keys are swept at most once a minute, not per connection.
        if self.leaf_sweep.due(now, crate::sni_limits::PRUNE_INTERVAL_SECS) {
            let retire_before = now.saturating_sub(attestation::DETERMINISTIC_VALIDITY_SECS + PREVIOUS_KEY_RETENTION_SECS);
            let stale: Vec<[u8; 32]> = self
                .leaf_by_spki
                .iter()
                .filter(|(_, k)| k.created < retire_before)
                .map(|(h, _)| *h)
                .collect();
            for h in stale {
                self.leaf_by_spki.remove(&h);
                self.det_quotes.remove(&h);
            }
        }
        if let Some(k) = self.leaf_keys.get(sni) {
            if now < k.created + attestation::DETERMINISTIC_VALIDITY_SECS {
                return Ok(k.clone());
            }
        }
        let k = attestation::new_leaf_key(now)?;
        crate::sni_limits::make_room(&mut self.leaf_keys, sni, crate::sni_limits::MAX_NAME_ENTRIES);
        self.leaf_keys.insert(sni.to_string(), k.clone());
        self.leaf_by_spki.insert(k.spki_hash, k.clone());
        Ok(k)
    }

    /// The cached deterministic quote of a leaf key, minted on first use.
    fn deterministic_quote(&mut self, key: &LeafKey, now: u64) -> Result<(Vec<u8>, String), String> {
        if let Some(d) = self.det_quotes.get(&key.spki_hash) {
            if now < d.minted + attestation::DETERMINISTIC_VALIDITY_SECS {
                return Ok((d.quote.clone(), d.quote_time.clone()));
            }
        }
        let quote_time = enclave_os_common::attest::format_quote_time(now as i64);
        let rd = enclave_os_common::attest::deterministic_report_data(&key.spki_der, &quote_time, None);
        let quote = attestation::sgx_quote(&rd)?;
        self.det_quotes.insert(
            key.spki_hash,
            DetQuote { quote: quote.clone(), quote_time: quote_time.clone(), minted: now },
        );
        Ok((quote, quote_time))
    }

    /// Serve `POST /__privasys/attest` on `session`: deterministic or challenge
    /// evidence for the leaf the client received, or accept the client's own
    /// evidence (present) on a mutual leg.
    fn handle_attest(
        &mut self,
        session: &mut RaTlsSession,
        http_req: &enclave_os_common::protocol::HttpRequest,
    ) -> HttpHandleResult {
        use enclave_os_common::protocol::HttpMethod;
        use enclave_os_common::attest::{
            self as at, AttestRequest, AttestResponse, CONTEXT_LEN, EXPORTER_LABEL_CLIENT,
            EXPORTER_LABEL_SERVER, PROTOCOL_VERSION,
        };

        if http_req.method != HttpMethod::Post {
            return HttpHandleResult::err(405, "method not allowed");
        }
        // The gateway's terminate path serves the public certificate; evidence
        // cannot be bound to that outer leg.
        if http_req.edge_terminated || http_req.direct {
            return HttpHandleResult::err(404, "no evidence on the gateway terminate path or a direct name");
        }
        let req: AttestRequest = match serde_json::from_slice(&http_req.body) {
            Ok(r) => r,
            Err(_) => return HttpHandleResult::err(400, "malformed attest request"),
        };
        if req.v != PROTOCOL_VERSION {
            return HttpHandleResult::err(400, "unsupported protocol version");
        }
        // What we stamp on our own evidence: trusted time, or the frozen
        // floor when there is none. Checks on the peer's evidence below use
        // trusted time only and fail closed.
        let now = crate::trustedtime::issue_secs();

        match req.mode.as_str() {
            "deterministic" | "challenge" => {
                let leaf = match at::b64_decode(&req.leaf) {
                    Ok(h) if h.len() == 32 => {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(&h);
                        a
                    }
                    _ => return HttpHandleResult::err(400, "leaf must be the base64url SHA-256 of the leaf SPKI"),
                };
                let Some(key) = self.leaf_by_spki.get(&leaf).cloned() else {
                    return HttpHandleResult::err(404, "unknown leaf");
                };
                let (quote, quote_time) = if req.mode == "deterministic" {
                    match self.deterministic_quote(&key, now) {
                        Ok(v) => v,
                        Err(e) => {
                            enclave_log_error!("deterministic quote failed: {}", e);
                            return HttpHandleResult::err(503, "quote provider unavailable");
                        }
                    }
                } else {
                    let ctx = match req.context.as_deref().map(at::b64_decode) {
                        Some(Ok(c)) if c.len() == CONTEXT_LEN => c,
                        _ => return HttpHandleResult::err(400, "context must be 32 bytes, base64url"),
                    };
                    let hctx = match session.export_hctx(EXPORTER_LABEL_SERVER, &ctx) {
                        Ok(h) => h,
                        Err(_) => return HttpHandleResult::err(400, "exporter unavailable on this connection"),
                    };
                    let rd = at::challenge_report_data(&key.spki_der, &ctx, &hctx, None);
                    match attestation::sgx_quote(&rd) {
                        Ok(q) => (q, at::format_quote_time(now as i64)),
                        Err(e) => {
                            enclave_log_error!("challenge quote failed: {}", e);
                            return HttpHandleResult::err(503, "quote provider unavailable");
                        }
                    }
                };
                session.set_attestation(if req.mode == "deterministic" { "deterministic" } else { "challenge" });
                let mut resp = AttestResponse {
                    v: PROTOCOL_VERSION,
                    mode: req.mode.clone(),
                    tee: "sgx".to_string(),
                    quote: at::b64_encode(&quote),
                    gpu_evidence: None,
                    quote_time,
                    client_evidence: "none".to_string(),
                    client_context: None,
                    error: None,
                };
                // A caller whose client certificate claims a fleet identity (the
                // workload app-id extension) must prove it: a mutual leg, and the
                // context is remembered for the present message. A bare key-holder
                // certificate (a CLI user with a holder-of-key grant) claims no
                // enclave identity, gets no evidence demand and no Tee principal.
                if session
                    .peer_cert_der()
                    .map(|d| leaf_claims_enclave_identity(&d))
                    .unwrap_or(false)
                {
                    use ring::rand::{SecureRandom, SystemRandom};
                    let mut cc = [0u8; CONTEXT_LEN];
                    if SystemRandom::new().fill(&mut cc).is_err() {
                        return HttpHandleResult::err(500, "rng");
                    }
                    session.set_client_context(cc);
                    resp.client_evidence = "required".to_string();
                    resp.client_context = Some(at::b64_encode(&cc));
                }
                HttpHandleResult::ok(serde_json::to_vec(&resp).unwrap_or_default())
            }
            "present" => {
                let Some(peer_der) = session.peer_cert_der() else {
                    return HttpHandleResult::err(400, "no client certificate on this connection");
                };
                let Some(cc) = session.take_client_context() else {
                    return HttpHandleResult::err(400, "no pending client_context for this connection");
                };
                match req.context.as_deref().map(at::b64_decode) {
                    Some(Ok(c)) if c == cc => {}
                    _ => return HttpHandleResult::err(400, "context does not match the client_context issued"),
                }
                let quote = match req.quote.as_deref().map(at::b64_decode) {
                    Some(Ok(q)) if !q.is_empty() => q,
                    _ => return HttpHandleResult::err(400, "quote must be base64url"),
                };
                let gpu_evidence = match req.gpu_evidence.as_deref().filter(|g| !g.is_empty()).map(at::b64_decode) {
                    Some(Ok(g)) => Some(g),
                    Some(Err(_)) => return HttpHandleResult::err(400, "gpu_evidence must be base64url"),
                    None => None,
                };
                let tee = req.tee.clone().unwrap_or_else(|| "sgx".to_string());
                let quote_time = req.quote_time.clone().unwrap_or_default();
                let now = match crate::trustedtime::now_secs() {
                    Ok(t) => t,
                    Err(_) => return HttpHandleResult::err(503, "no trusted time"),
                };
                if at::check_quote_time(&quote_time, now as i64).is_err() {
                    return HttpHandleResult::err(400, "quote_time out of range");
                }
                // The peer's leaf key.
                let spki = {
                    use x509_parser::prelude::*;
                    match X509Certificate::from_der(&peer_der) {
                        Ok((_, cert)) => enclave_os_common::quote::build_p256_spki_der(
                            cert.public_key().subject_public_key.as_ref(),
                        ),
                        Err(_) => return HttpHandleResult::err(400, "unparseable client certificate"),
                    }
                };
                let hctx = match session.export_hctx(EXPORTER_LABEL_CLIENT, &cc) {
                    Ok(h) => h,
                    Err(_) => return HttpHandleResult::err(400, "exporter unavailable on this connection"),
                };
                let expected = at::client_report_data(&spki, &cc, &hctx, gpu_evidence.as_deref());
                let actual = match enclave_os_common::quote::extract_report_data(&quote) {
                    Ok(rd) => rd,
                    Err(_) => return HttpHandleResult::err(400, "quote has no report_data"),
                };
                if actual[..] != expected[..] {
                    return HttpHandleResult::err(403, "client evidence does not commit to the presented certificate and this connection");
                }
                session.set_peer_evidence(enclave_os_common::modules::PeerEvidence {
                    tee,
                    quote,
                    gpu_evidence,
                    quote_time,
                });
                HttpHandleResult {
                    status: 204,
                    body: Vec::new(),
                    shutdown: false,
                    content_type: None,
                    extra_headers: Vec::new(),
                }
            }
            _ => HttpHandleResult::err(400, "unknown mode"),
        }
    }
}
