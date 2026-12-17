// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! HTTPS egress client – makes outbound HTTPS requests from inside the enclave.
//!
//! Uses rustls for TLS and a minimal HTTP/1.1 implementation. Network I/O
//! goes through the host, but the TLS termination happens inside the
//! enclave, so the host never sees plaintext.
//!
//! [`https_fetch`] blocks on the host's sockets (RPC). [`https_fetch_async`]
//! is for code running in a request task: it uses sockets the host proxy
//! drives ([`crate::netchan`]), and its network waits suspend the task
//! instead of the enclave. Both return an [`HttpResponse`] (status + headers
//! + body) and support all HTTP methods, custom headers, and optional RA-TLS
//! verification.

use std::io::{Read, Write};
use std::string::String;
use std::sync::{Arc, OnceLock};
use std::vec::Vec;

use core::mem;

use enclave_os_common::ocall;
use zeroize::Zeroizing;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme,
};

use x509_parser::prelude::*;

// sgx_types is provided by the Teaclave sysroot — gives us Quote3, Quote4,
// ReportBody, Report2Body with typed field access.
extern crate sgx_types;
use sgx_types::types::{Quote3, Quote4};

use enclave_os_common::oids;

// Re-export shared quote primitives for callers building `RaTlsPolicy` values.
pub use enclave_os_common::quote::TeeType;

/// Re-export of `rustls::RootCertStore` so downstream callers can refer to
/// the trust-anchor type without depending on `rustls` directly.
pub use rustls::RootCertStore;

// Re-export the dotted-string OIDs for callers building `ExpectedOid` values.
pub use enclave_os_common::oids::{
    CONFIG_MERKLE_ROOT_OID_STR as OID_CONFIG_MERKLE_ROOT,
    EGRESS_CA_HASH_OID_STR as OID_EGRESS_CA_HASH,
    COMBINED_WORKLOADS_HASH_OID_STR as OID_WASM_APPS_HASH,
    ATTESTATION_SERVERS_HASH_OID_STR as OID_ATTESTATION_SERVERS_HASH,
};

// =========================================================================
//  Constants
// =========================================================================

/// Maximum HTTP response body size (2 MiB).
///
/// Prevents a single response from dominating the enclave heap. Applied
/// both during the read loop (to stop reading early) and after HTTP parsing
/// (to truncate if Content-Length exceeded the cap).
pub const MAX_RESPONSE_BODY: usize = 2 * 1024 * 1024;

// =========================================================================
//  Mozilla root CA store (for general-purpose HTTPS egress)
// =========================================================================

static MOZILLA_ROOT_STORE: OnceLock<RootCertStore> = OnceLock::new();

/// Returns a shared reference to the Mozilla root CA store.
///
/// The store is lazily initialized from `webpki-roots` on first call
/// (~150 root CAs). Subsequent calls return the cached reference.
pub fn mozilla_root_store() -> &'static RootCertStore {
    MOZILLA_ROOT_STORE.get_or_init(|| {
        let mut store = RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        store
    })
}

/// Build a fresh [`RootCertStore`] from caller-supplied DER root certificates.
///
/// Useful for callers (e.g. the WASM SDK host shim) that want to use a
/// custom set of trust anchors without depending on `rustls` directly.
/// Returns an error if any DER cannot be parsed as an X.509 certificate.
pub fn root_store_from_der<I, B>(ders: I) -> Result<RootCertStore, String>
where
    I: IntoIterator<Item = B>,
    B: Into<Vec<u8>>,
{
    let mut store = RootCertStore::empty();
    for (i, der) in ders.into_iter().enumerate() {
        store
            .add(rustls::pki_types::CertificateDer::from(der.into()))
            .map_err(|e| format!("ca-roots-der[{}]: invalid root certificate: {}", i, e))?;
    }
    Ok(store)
}

// =========================================================================
//  Full HTTP response type
// =========================================================================

/// A parsed HTTP response with status code, headers, and body.
#[derive(Clone)]
pub struct HttpResponse {
    /// HTTP status code (e.g. 200, 404, 500).
    pub status: u16,
    /// Response headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Response body (truncated to [`MAX_RESPONSE_BODY`] bytes).
    pub body: Vec<u8>,
}

impl core::fmt::Debug for HttpResponse {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("headers", &"<protected>")
            .field("body", &"<protected>")
            .finish()
    }
}

// =========================================================================
//  RA-TLS verification types
// =========================================================================

/// Mock quote prefix used in development/test builds.
/// Only available when the `mock` feature is enabled.
#[cfg(feature = "mock")]
const MOCK_PREFIX: &[u8] = b"MOCK_QUOTE:";

/// How the verifier reproduces the 64-byte `ReportData` field in the quote.
///
/// Both modes compute `SHA-512( SHA-256(pubkey) || binding )`, but the
/// *pubkey encoding* and the *binding* differ:
///
/// | TEE | Pubkey encoding | Deterministic binding | Challenge binding |
/// |-----|-----------------|----------------------|-------------------|
/// | SGX | Raw EC point (65 B) | *skipped* (creation_time not in cert) | Client nonce |
/// | TDX | Full SPKI DER (91 B) | `NotBefore` as `"YYYY-MM-DDTHH:MMZ"` | Client nonce |
#[derive(Debug, Clone)]
pub enum ReportDataBinding {
    /// Deterministic (RA-TLS v2 "trust the TEE" tier): the runtime's cached
    /// quote, `SHA-512(SHA-256(SPKI DER) || quote_time)` with `quote_time`
    /// carried in the attest response. No session binding.
    Deterministic,

    /// Challenge mode (RA-TLS v2, the default tier): after the handshake the
    /// client asks for a quote bound to a fresh context and this connection's
    /// RFC 8446 exporter value, `SHA-512(SHA-256(SPKI DER) || context || hctx)`.
    /// Level 3 binding.
    ChallengeResponse,
}

/// An expected X.509 extension OID and its value.
///
/// Used in [`RaTlsPolicy::expected_oids`] to verify configuration-specific
/// extensions embedded in RA-TLS certificates (e.g. config Merkle root,
/// egress CA bundle hash, WASM apps hash).
///
/// # Example
///
/// ```rust,ignore
/// use enclave_os_egress::client::{ExpectedOid, OID_CONFIG_MERKLE_ROOT};
///
/// let expected_merkle = ExpectedOid {
///     oid: OID_CONFIG_MERKLE_ROOT.into(),
///     expected_value: known_good_merkle_root.to_vec(),
/// };
/// ```
#[derive(Debug, Clone)]
pub struct ExpectedOid {
    /// Dotted-string OID (e.g. `"1.3.6.1.4.1.65230.1.1"`).
    ///
    /// Use the constants [`OID_CONFIG_MERKLE_ROOT`], [`OID_EGRESS_CA_HASH`],
    /// [`OID_WASM_APPS_HASH`], or [`OID_ATTESTATION_SERVERS_HASH`] for well-known
    /// Privasys OIDs.
    pub oid: String,
    /// Expected raw extension value. The certificate's extension value must
    /// match this exactly.
    pub expected_value: Vec<u8>,
}

/// RA-TLS verification policy.
///
/// Pass to [`https_fetch`] to verify the
/// remote server's RA-TLS certificate after standard chain validation.
///
/// ## What is verified
///
/// 1. **Quote presence** — the leaf certificate must contain an attestation
///    quote in the expected TEE-specific X.509 extension.
/// 2. **Measurement registers** — MRENCLAVE / MRSIGNER (SGX) or MRTD (TDX)
///    must match the provided expected values (when set).
/// 3. **ReportData binding** — `SHA-512(SHA-256(pubkey) || binding)` is
///    verified according to the [`report_data`](Self::report_data) mode.
///    See [`ReportDataBinding`] for details.
/// 4. **Configuration OIDs** — custom X.509 extensions (config Merkle root,
///    egress CA hash, WASM apps hash, etc.) are compared against expected
///    values when provided in [`expected_oids`](Self::expected_oids).
/// 5. **Attestation server verification** — when
///    [`attestation_servers`](Self::attestation_servers) is non-empty, the
///    raw attestation quote is POSTed to each server for cryptographic
///    verification (signature chain, TCB status, platform identity).  The
///    attestation server is TEE-agnostic (SGX, TDX, SEV-SNP, etc.).
///    All servers must confirm the quote.
#[derive(Debug, Clone)]
pub struct RaTlsPolicy {
    /// Which TEE type to expect.
    pub tee: TeeType,
    /// Expected MRENCLAVE (SGX, 32 bytes). `None` = skip check.
    pub mr_enclave: Option<[u8; 32]>,
    /// Expected MRSIGNER (SGX, 32 bytes). `None` = skip check.
    pub mr_signer: Option<[u8; 32]>,
    /// Expected MRTD (TDX, 48 bytes). `None` = skip check.
    pub mr_td: Option<[u8; 48]>,
    /// How to verify the quote's 64-byte ReportData field.
    ///
    /// Defaults to [`ReportDataBinding::Deterministic`] which reproduces the
    /// binding from the certificate's public key and `NotBefore` (TDX) or
    /// skips verification (SGX deterministic — creation_time unavailable).
    ///
    /// Set to [`ReportDataBinding::ChallengeResponse`] when the client
    /// included a nonce in TLS extension `0xFFBB`.
    pub report_data: ReportDataBinding,
    /// Expected configuration OIDs to verify in the certificate.
    ///
    /// Each entry specifies an OID and its expected raw value. Common OIDs:
    ///
    /// | Constant | OID | What it proves |
    /// |----------|-----|----------------|
    /// | [`OID_CONFIG_MERKLE_ROOT`] | `1.3.6.1.4.1.65230.2.1` | All config inputs (Merkle tree root) |
    /// | [`OID_EGRESS_CA_HASH`] | `1.3.6.1.4.1.65230.2.2` | Egress CA bundle identity |
    /// | [`OID_WASM_APPS_HASH`] | `1.3.6.1.4.1.65230.2.4` | Combined workloads (WASM apps) hash |
    /// | [`OID_ATTESTATION_SERVERS_HASH`] | `1.3.6.1.4.1.65230.2.3` | Attestation server URL list identity |
    ///
    /// An empty `Vec` (the default) skips OID verification.
    pub expected_oids: Vec<ExpectedOid>,

    /// Attestation server URLs for cryptographic quote verification.
    ///
    /// When non-empty, the raw attestation quote from the server's
    /// certificate is POSTed to each URL.  **All** servers must confirm
    /// the quote for the TLS handshake to succeed.
    ///
    /// This enables multi-party trust: the enclave operator and the secret
    /// owner can each run an independent attestation verification server.
    ///
    /// The Privasys attestation server is TEE-agnostic and supports
    /// Intel SGX, Intel TDX, AMD SEV-SNP, NVIDIA, and ARM CCA.
    ///
    /// The default is an empty `Vec` (no remote verification).  Callers
    /// who want attestation server verification can populate this from
    /// the core attestation server config via
    /// [`enclave_os_common::attestation_servers::server_urls()`].
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let servers = enclave_os_common::attestation_servers::server_urls();
    ///
    /// let policy = RaTlsPolicy {
    ///     // ... other fields ...
    ///     attestation_servers: servers,
    /// };
    /// ```
    pub attestation_servers: Vec<String>,

    /// Opt-in Intel TCB-status enforcement on the attestation servers'
    /// reported `tcbStatus`. `None` (the default) = no acceptance check
    /// beyond the always-on rejection of `"Revoked"`. `Some(set)` = the
    /// secure floor (`UpToDate`, `SWHardeningNeeded`) always passes and any
    /// other reported status must be listed in `set` (`Some(vec![])` =
    /// strict floor-only). Opt-in so existing callers keep their behaviour
    /// on fleets that report `ConfigurationAndSWHardeningNeeded`.
    pub acceptable_tcb_statuses: Option<Vec<String>>,

    /// Mutual RA-TLS: when `Some`, the connection presents a client
    /// certificate carrying this (OS-derived) app identity, minted by the
    /// registered [`EnclaveClientCertSigner`] and bound to the server's
    /// challenge. `None` (the default) presents no client certificate.
    pub client_identity: Option<ClientCertIdentity>,

    /// Attested cross-enclave dependency set (the canonical OID 6.1 encoding).
    /// Runtime-owned: injected from the calling app's sealed metadata, NOT from
    /// the app's own request, so the app cannot weaken it. When `Some` and the
    /// peer presents an app-id (OID 3.6) that this set pins, the peer MUST match
    /// the pinned identity (measurement + required OIDs) or the handshake fails
    /// closed. A peer whose app-id is not a declared dependency is unaffected
    /// (the ordinary policy above governs it). `None` (the default) disables the
    /// check.
    pub dependencies: Option<Vec<u8>>,
}

/// Perform a full HTTPS request with any method, custom headers, and
/// optional body. Returns the complete [`HttpResponse`] (status, headers,
/// body).
///
/// ## Parameters
///
/// | Param | Description |
/// |-------|-------------|
/// | `method` | HTTP method string (`"GET"`, `"POST"`, `"PUT"`, `"DELETE"`, `"PATCH"`, `"HEAD"`, `"OPTIONS"`). |
/// | `url` | Full URL (`https://host[:port]/path`). Only `https://` is supported. |
/// | `headers` | Custom request headers as `(name, value)` pairs. `Host` and `Connection: close` are always added. |
/// | `body` | Optional request body. `Content-Length` is added automatically unless already present in `headers`. |
/// | `root_store` | Trusted root CAs for TLS certificate validation. |
/// | `ratls` | Optional RA-TLS policy for attestation verification. |
///
/// ## Example
///
/// ```rust,ignore
/// use enclave_os_egress::client::{https_fetch, mozilla_root_store};
///
/// let resp = https_fetch(
///     "GET",
///     "https://example.com/api/data",
///     &[("Accept".into(), "application/json".into())],
///     None,
///     mozilla_root_store(),
///     None,
/// )?;
/// assert_eq!(resp.status, 200);
/// ```
pub fn https_fetch(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    root_store: &RootCertStore,
    ratls: Option<&RaTlsPolicy>,
) -> Result<HttpResponse, String> {
    https_fetch_timed(method, url, headers, body, root_store, ratls, &mut FetchTimings::default())
}

/// Where the time of one [`https_fetch_timed`] went, in milliseconds of the
/// enclave's clock. A phase not reached stays 0.
#[derive(Debug, Clone, Copy, Default)]
pub struct FetchTimings {
    /// TCP connect.
    pub connect_ms: u64,
    /// TLS handshake.
    pub tls_ms: u64,
    /// From the request sent to the first response bytes.
    pub headers_ms: u64,
    /// The whole call.
    pub total_ms: u64,
}

fn clock_ms() -> u64 {
    ocall::get_current_time_ms().unwrap_or(0)
}

/// [`https_fetch`], recording where the time went in `timings`, also when
/// the call fails.
pub fn https_fetch_timed(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    root_store: &RootCertStore,
    ratls: Option<&RaTlsPolicy>,
    timings: &mut FetchTimings,
) -> Result<HttpResponse, String> {
    let (host, port, path) = parse_url(url)?;
    let request_bytes = build_request(method, &host, &path, headers, body)?;

    // Blocking RPC sockets never leave the future pending.
    poll_to_completion(https_request_inner(
        &host,
        port,
        &request_bytes,
        root_store,
        ratls,
        false,
        Some(timings),
    ))
}

/// [`https_fetch`] for code running in a request task: the network waits
/// suspend the task instead of blocking the enclave, over sockets the host
/// proxy drives ([`crate::netchan`]). Falls back to blocking sockets when
/// the data channel is not up.
pub async fn https_fetch_async(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    root_store: &RootCertStore,
    ratls: Option<&RaTlsPolicy>,
) -> Result<HttpResponse, String> {
    let (host, port, path) = parse_url(url)?;
    let request_bytes = build_request(method, &host, &path, headers, body)?;
    https_request_inner(
        &host,
        port,
        &request_bytes,
        root_store,
        ratls,
        crate::netchan::is_available(),
        None,
    )
    .await
}

/// The HTTP/1.1 request bytes. They can carry bearer tokens and other
/// protected material, so the buffer wipes itself when dropped.
fn build_request(
    method: &str,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    // The URL and headers can come from a WASM guest and are interpolated
    // below; refuse anything that would break out of its line.
    enclave_os_common::protocol::check_outbound_request(
        host,
        path,
        headers,
        body.map(|b| b.len()),
    )?;

    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        method, path, host
    );
    for (k, v) in headers {
        request.push_str(&format!("{}: {}\r\n", k, v));
    }
    if let Some(b) = body {
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length")) {
            request.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
    }
    request.push_str("\r\n");

    let mut request_bytes = Zeroizing::new(request.into_bytes());
    if let Some(b) = body {
        request_bytes.extend_from_slice(b);
    }
    Ok(request_bytes)
}

/// Poll a future that never waits (all its I/O blocks) to completion.
fn poll_to_completion<F: core::future::Future>(fut: F) -> F::Output {
    use core::task::{Context, Poll, Waker};
    let mut fut = core::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

/// Where an HTTPS request's bytes go.
enum Transport {
    /// A blocking socket in the host, over RPC.
    Rpc(i32),
    /// A socket the host proxy drives; reads suspend the caller's task.
    Chan(crate::netchan::NetConn),
}

impl Transport {
    fn connect(host: &str, port: u16, async_io: bool) -> Result<Self, String> {
        if async_io {
            crate::netchan::NetConn::connect(host, port).map(Transport::Chan)
        } else {
            ocall::net_tcp_connect(host, port)
                .map(Transport::Rpc)
                .map_err(|e| format!("TCP connect failed: {}", e))
        }
    }

    fn send(&mut self, data: &[u8]) -> Result<(), ()> {
        match self {
            Transport::Rpc(fd) => {
                let mut offset = 0;
                while offset < data.len() {
                    offset += ocall::net_send(*fd, &data[offset..]).map_err(|_| ())?;
                }
                Ok(())
            }
            Transport::Chan(conn) => conn.send(data).map_err(|_| ()),
        }
    }

    async fn recv(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        match self {
            Transport::Rpc(fd) => ocall::net_recv(*fd, buf).map_err(|e| format!("{e}")),
            Transport::Chan(conn) => conn.recv(buf).await,
        }
    }

    fn close(self) {
        match self {
            Transport::Rpc(fd) => ocall::net_close(fd),
            Transport::Chan(conn) => drop(conn),
        }
    }
}

/// Internal: perform an HTTPS request and return the full parsed response.
/// `async_io` selects the data-channel transport.
async fn https_request_inner(
    host: &str,
    port: u16,
    request: &[u8],
    root_store: &RootCertStore,
    ratls: Option<&RaTlsPolicy>,
    async_io: bool,
    mut timings: Option<&mut FetchTimings>,
) -> Result<HttpResponse, String> {
    let (tls_config, identity_auth) = build_client_config(root_store, ratls)
        .map_err(|e| e.to_string())?;

    let start = timings.as_ref().map(|_| clock_ms());
    let net = Transport::connect(host, port, async_io);
    if let (Some(t), Some(s)) = (timings.as_deref_mut(), start) {
        t.connect_ms = clock_ms().saturating_sub(s);
    }
    let mut net = match net {
        Ok(n) => n,
        Err(e) => {
            if let (Some(t), Some(s)) = (timings.as_deref_mut(), start) {
                t.total_ms = clock_ms().saturating_sub(s);
            }
            return Err(e);
        }
    };
    let result = https_exchange(
        &mut net,
        host,
        request,
        tls_config,
        identity_auth,
        ratls,
        timings.as_deref_mut(),
    )
    .await;
    net.close();
    if let (Some(t), Some(s)) = (timings, start) {
        t.total_ms = clock_ms().saturating_sub(s);
    }
    result
}

/// The TLS session and HTTP exchange on a connected transport.
async fn https_exchange(
    net: &mut Transport,
    host: &str,
    request: &[u8],
    tls_config: Arc<ClientConfig>,
    identity_auth: Option<Arc<IdentityClientAuth>>,
    ratls: Option<&RaTlsPolicy>,
    mut timings: Option<&mut FetchTimings>,
) -> Result<HttpResponse, String> {
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| "invalid server name".to_string())?;
    let mut tls_conn = ClientConnection::new(tls_config, server_name.to_owned())
        .map_err(|e| format!("TLS init failed: {}", e))?;

    let tls_start = timings.as_ref().map(|_| clock_ms());
    let handshake = tls_handshake(net, &mut tls_conn).await;
    if let (Some(t), Some(s)) = (timings.as_deref_mut(), tls_start) {
        t.tls_ms = clock_ms().saturating_sub(s);
    }
    handshake.map_err(|e| format!("TLS handshake failed: {e}"))?;

    // RA-TLS v2: the evidence exchange runs after the handshake and before
    // any request data. The quote is verified against the policy
    // (measurements, report_data predicted from the leaf key and, in
    // challenge mode, from our context and this connection's exporter value,
    // attestation servers, dependencies). Fails closed.
    if let Some(policy) = ratls {
        attest_exchange(net, &mut tls_conn, policy, identity_auth.as_ref()).await?;
    }

    // Send the HTTP request.
    {
        let mut writer = tls_conn.writer();
        writer.write_all(request).map_err(|e| format!("write failed: {}", e))?;
    }
    flush_tls(net, &mut tls_conn).map_err(|_| "flush failed".to_string())?;
    let mut sent_at = timings.as_ref().map(|_| clock_ms());

    // Read the complete response with cursor-based multi-record TLS
    // reads. We MUST drain decrypted plaintext between successive
    // `process_new_packets` calls — otherwise rustls's internal
    // received-plaintext buffer fills up on large responses (each
    // 16 KiB TLS record contributes ~16 KiB plaintext) and yields
    // `Custom { kind: Other, error: "received plaintext buffer full" }`.
    let mut response_data = Vec::new();
    let mut net_buf = vec![0u8; 16384];
    let mut app_buf = vec![0u8; 16384];
    let mut body_limit_hit = false;

    // Disable rustls's internal plaintext buffer cap; we drain
    // aggressively below and enforce our own MAX_RESPONSE_BODY limit
    // on `response_data`.
    tls_conn.set_buffer_limit(None);

    'outer: loop {
        match net.recv(&mut net_buf).await {
            Ok(0) => break,
            Ok(n) => {
                if let (Some(t), Some(s)) = (timings.as_deref_mut(), sent_at.take()) {
                    t.headers_ms = clock_ms().saturating_sub(s);
                }
                // A single recv may contain multiple TLS records.
                // Feed them all to rustls, draining plaintext after
                // each decryption pass.
                let mut cursor = std::io::Cursor::new(&net_buf[..n]);
                while (cursor.position() as usize) < n {
                    match tls_conn.read_tls(&mut cursor) {
                        Ok(0) => break,
                        Ok(_) => {
                            tls_conn.process_new_packets()
                                .map_err(|e| format!("TLS error: {:?}", e))?;

                            // Drain plaintext NOW (inside the cursor
                            // loop) so the rustls deframer / decrypter
                            // buffers stay near-empty across the
                            // remaining records in this chunk.
                            loop {
                                match tls_conn.reader().read(&mut app_buf) {
                                    Ok(0) => break,
                                    Ok(m) => {
                                        response_data.extend_from_slice(&app_buf[..m]);
                                        if response_data.len() > MAX_RESPONSE_BODY + 16384 {
                                            body_limit_hit = true;
                                            break;
                                        }
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                    Err(_) => break,
                                }
                            }
                            if body_limit_hit {
                                break 'outer;
                            }
                        }
                        Err(e) => return Err(format!("read_tls error: {:?}", e)),
                    }
                }
            }
            Err(_) => break,
        }
    }

    // Close (the caller closes the transport).
    tls_conn.send_close_notify();
    let _ = flush_tls(net, &mut tls_conn);

    // Parse HTTP response.
    let (status, headers, mut body) = parse_http_response(&response_data)?;
    if body.len() > MAX_RESPONSE_BODY {
        body.truncate(MAX_RESPONSE_BODY);
    }
    Ok(HttpResponse { status, headers, body })
}

// =========================================================================
//  RA-TLS client authentication (mutual attestation)
// =========================================================================

/// The per-app measurement a client RA-TLS certificate must carry so the
/// remote enclave (e.g. an Enclave Vault) can authorise it via OID 3.2 / 3.6.
///
/// These values are **derived by the OS from real enclave state** (the loaded
/// component's code hash, the platform-assigned app id) — never supplied by an
/// untrusted caller. A connection presents a client cert iff its
/// [`RaTlsPolicy::client_identity`] is `Some`.
#[derive(Debug, Clone)]
pub struct ClientCertIdentity {
    /// App code hash (`sha256(cwasm)`), stamped at OID 3.2.
    pub code_hash: Vec<u8>,
    /// App-id, stamped at OID 3.6 (MR_APP). `None` keeps the MR_ENCLAVE shape.
    pub app_id: Option<Vec<u8>>,
}

/// Signs the enclave's RA-TLS **client** certificate for mutual attestation.
///
/// Implemented by the OS, which holds the SGX quote primitive and the enclave
/// CA signing key, and registered **once** at enclave init via
/// [`register_enclave_client_cert_signer`]. This keeps `egress` decoupled from
/// the attestation crate: egress never sees CA material, and a caller can only
/// name which app identity to present (via the policy) — the OS stamps the
/// real measurement and signs.
pub trait EnclaveClientCertSigner: Send + Sync {
    /// Mint a client identity carrying `identity` (code digest OID 4.2, app id
    /// OID 4.1), no evidence. Returns `(cert_chain_der, pkcs8_key_der)`, or
    /// `None` to decline. `now` is seconds since the epoch.
    fn identity(&self, identity: &ClientCertIdentity, now: u64) -> Option<(Vec<Vec<u8>>, Vec<u8>)>;

    /// Produce the SGX quote over `report_data` that proves the identity on one
    /// connection (the verifier predicted `report_data` from the identity key,
    /// its client context and the connection's exporter value).
    fn evidence(&self, report_data: &[u8; 64]) -> Option<Vec<u8>>;
}

static CLIENT_CERT_SIGNER: OnceLock<&'static dyn EnclaveClientCertSigner> = OnceLock::new();

/// Register the OS's client-certificate signer. Call once during enclave init,
/// after the enclave CA is available. Subsequent calls are ignored.
pub fn register_enclave_client_cert_signer(signer: &'static dyn EnclaveClientCertSigner) {
    let _ = CLIENT_CERT_SIGNER.set(signer);
}

/// Exposes the OS's attestation facts to higher crates (notably the wasm crate's
/// vault directory client and key-policy authoring), which cannot call the
/// attestation crate directly because the dep runs enclave→wasm.
///
/// Implemented by the OS (it holds the SGX quote primitive and can self-report)
/// and registered once at enclave init via [`register_enclave_attestation_provider`].
/// Mirrors [`EnclaveClientCertSigner`]: the OS — not the caller — produces the
/// real measurement; a quote travels in the request body, not the TLS layer, so
/// it authenticates the enclave to a verifier that is **not** an RA-TLS peer (in
/// particular the management-service vault directory behind a TLS-terminating LB).
pub trait EnclaveAttestationProvider: Send + Sync {
    /// Return a DCAP quote whose ReportData binds `nonce`, or `None` to decline.
    fn quote(&self, nonce: &[u8]) -> Option<Vec<u8>>;
    /// This enclave's own runtime MRENCLAVE (code identity), for self-authoring a
    /// vault key policy that pins the running runtime as the `Tee` measurement.
    fn self_mrenclave(&self) -> Option<[u8; 32]>;
}

static ATTESTATION_PROVIDER: OnceLock<&'static dyn EnclaveAttestationProvider> = OnceLock::new();

/// Register the OS's attestation provider. Call once during enclave init.
/// Subsequent calls are ignored.
pub fn register_enclave_attestation_provider(provider: &'static dyn EnclaveAttestationProvider) {
    let _ = ATTESTATION_PROVIDER.set(provider);
}

/// Produce an attestation quote binding `nonce`, via the registered
/// [`EnclaveAttestationProvider`]. `None` if none is registered (e.g. the host
/// build) or it declined.
pub fn enclave_attestation_quote(nonce: &[u8]) -> Option<Vec<u8>> {
    ATTESTATION_PROVIDER.get().and_then(|p| p.quote(nonce))
}

/// This enclave's own runtime MRENCLAVE, via the registered
/// [`EnclaveAttestationProvider`]. `None` if none is registered.
pub fn enclave_self_mrenclave() -> Option<[u8; 32]> {
    ATTESTATION_PROVIDER.get().and_then(|p| p.self_mrenclave())
}

/// Adapter that presents the enclave's client identity during the handshake,
/// minted via the registered [`EnclaveClientCertSigner`]. The identity carries
/// no evidence; evidence is presented after the handshake when the server
/// requires it (see `attest_exchange`).
#[derive(Debug)]
struct IdentityClientAuth {
    identity: ClientCertIdentity,
    provider: Arc<CryptoProvider>,
    /// DER of the leaf presented in the handshake, for the present step.
    presented: std::sync::Mutex<Option<Vec<u8>>>,
}

impl IdentityClientAuth {
    fn presented_leaf(&self) -> Option<Vec<u8>> {
        self.presented.lock().ok().and_then(|g| g.clone())
    }
}

impl ResolvesClientCert for IdentityClientAuth {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let signer = *CLIENT_CERT_SIGNER.get()?;
        let (chain_der, pkcs8) = signer.identity(&self.identity, now_unix().ok()?)?;
        if let Ok(mut g) = self.presented.lock() {
            *g = chain_der.first().cloned();
        }
        let certs: Vec<CertificateDer<'static>> =
            chain_der.into_iter().map(CertificateDer::from).collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8));
        let signing_key = self.provider.key_provider.load_private_key(key).ok()?;
        Some(Arc::new(CertifiedKey::new(certs, signing_key)))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The enclave's trusted time for rustls: certificate validity is checked
/// against it, never against the host clock the TLS stack would otherwise
/// read. No trusted time makes the handshake fail.
#[derive(Debug)]
struct TrustedTime;

impl rustls::time_provider::TimeProvider for TrustedTime {
    fn current_time(&self) -> Option<UnixTime> {
        ocall::get_current_time_ms()
            .ok()
            .map(|ms| UnixTime::since_unix_epoch(core::time::Duration::from_millis(ms)))
    }
}

/// Build a rustls `ClientConfig` using the provided root CAs.
///
/// When `ratls` is `Some`, a custom [`RaTlsVerifier`] is installed that
/// wraps the standard WebPKI chain validation with additional RA-TLS
/// checks (quote presence, measurements, ReportData binding).
///
/// When the policy's [`RaTlsPolicy::client_identity`] is `Some`, the client
/// presents a measurement-bound certificate minted on demand by the registered
/// [`EnclaveClientCertSigner`], for mutual attestation against a server that
/// requests one (e.g. a vault).
///
/// A mutual RA-TLS connection (the policy carries a client identity) offers
/// only the hybrid post-quantum group X25519MLKEM768 (see [`crate::kx`]), so
/// a server that cannot negotiate it fails the handshake. One-way RA-TLS and
/// standard TLS keep the default groups.
fn build_client_config(
    root_store: &RootCertStore,
    ratls: Option<&RaTlsPolicy>,
) -> Result<(Arc<ClientConfig>, Option<Arc<IdentityClientAuth>>), &'static str> {
    let mut identity_auth: Option<Arc<IdentityClientAuth>> = None;
    let mutual = ratls.map_or(false, |p| p.client_identity.is_some());
    let provider = Arc::new(crate::kx::client_provider(mutual));

    let config = if let Some(policy) = ratls {
        // Build a WebPkiServerVerifier for standard chain validation,
        // then wrap it with our RA-TLS verifier.
        let inner = WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store.clone()),
            provider.clone(),
        )
        .build()
        .map_err(|_| "WebPKI verifier build error")?;

        let verifier = RaTlsVerifier {
            inner,
            policy: policy.clone(),
        };

        let wants_client_cert = ClientConfig::builder_with_details(provider.clone(), Arc::new(TrustedTime))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| "TLS config error")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));
        let cfg = match &policy.client_identity {
            Some(identity) => {
                let auth = Arc::new(IdentityClientAuth {
                    identity: identity.clone(),
                    provider: provider.clone(),
                    presented: std::sync::Mutex::new(None),
                });
                identity_auth = Some(auth.clone());
                wants_client_cert.with_client_cert_resolver(auth)
            }
            None => wants_client_cert.with_no_client_auth(),
        };

        cfg
    } else {
        // Standard TLS — no RA-TLS verification. TLS 1.2 stays on offer:
        // public servers still exist that speak nothing newer (e.g. some
        // CDN edges). RA-TLS above needs the TLS 1.3 exporter.
        ClientConfig::builder_with_details(provider, Arc::new(TrustedTime))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| "TLS config error")?
            .with_root_certificates(root_store.clone())
            .with_no_client_auth()
    };

    Ok((Arc::new(config), identity_auth))
}

/// Perform the TLS handshake with cursor-based multi-record reads.
async fn tls_handshake(net: &mut Transport, tls_conn: &mut ClientConnection) -> Result<(), String> {
    loop {
        // Flush any pending outbound TLS data (e.g. ClientHello, Finished).
        flush_tls(net, tls_conn).map_err(|_| String::from("flush failed"))?;

        // In TLS 1.3 the handshake completes as soon as the client Finished
        // is flushed — there is nothing more to receive. Checking *after*
        // flush avoids a blocking recv on an idle socket.
        if !tls_conn.is_handshaking() {
            return Ok(());
        }

        // Read the next chunk of TLS handshake data from the server.
        let mut buf = vec![0u8; 16384];
        match net.recv(&mut buf).await {
            Ok(n) if n > 0 => {
                // A single recv may contain multiple TLS records; drain
                // them all via cursor.
                let mut cursor = std::io::Cursor::new(&buf[..n]);
                while (cursor.position() as usize) < n {
                    match tls_conn.read_tls(&mut cursor) {
                        Ok(0) => break,
                        // The peer-cert verifier runs inside process_new_packets,
                        // so its rejection reason surfaces here — propagate it.
                        Ok(_) => {
                            tls_conn.process_new_packets().map_err(|e| format!("{e}"))?;
                        }
                        Err(e) => return Err(format!("read_tls: {e}")),
                    }
                }
            }
            Ok(_) => {
                // EOF — server closed before handshake completed.
                return Err(String::from("server closed before handshake completed"));
            }
            Err(_) => {
                // Read error.
                return Err(String::from("network read error"));
            }
        }
    }
}

/// Flush TLS output to the network.
fn flush_tls(net: &mut Transport, tls_conn: &mut ClientConnection) -> Result<(), i32> {
    let mut buf = vec![0u8; 16384];
    loop {
        let mut cursor = std::io::Cursor::new(&mut buf[..]);
        match tls_conn.write_tls(&mut cursor) {
            Ok(0) => break,
            Ok(n) => net.send(&buf[..n]).map_err(|_| -1)?,
            Err(_) => return Err(-1),
        }
    }
    Ok(())
}

/// Parse a URL into (host, port, path). Only `https://` is supported.
pub fn parse_url(url: &str) -> Result<(String, u16, String), String> {
    let url = url.trim();

    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "only https:// URLs are supported".to_string())?;

    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };

    let (host, port) = match host_port.rfind(':') {
        Some(i) => {
            let port: u16 = host_port[i + 1..]
                .parse()
                .map_err(|_| "invalid port".to_string())?;
            (&host_port[..i], port)
        }
        None => (host_port, 443u16),
    };

    Ok((String::from(host), port, String::from(path)))
}

/// Parse a raw HTTP response into (status, headers, body).
fn parse_http_response(
    data: &[u8],
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let sep = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("invalid HTTP response: no header terminator")?;

    let header_bytes = &data[..sep];
    let raw_body = &data[sep + 4..];

    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| "invalid HTTP response: non-UTF-8 headers")?;

    let mut lines = header_str.lines();
    let status_line = lines.next().ok_or("empty HTTP response")?;

    // Parse "HTTP/1.1 200 OK"
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("invalid status line")?
        .parse()
        .map_err(|_| "invalid status code")?;

    let mut headers = Vec::new();
    let mut chunked = false;
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim().to_string();
            let value = value.trim().to_string();
            // A reverse proxy (e.g. Caddy in front of the management-service)
            // streams larger JSON with `Transfer-Encoding: chunked` rather than a
            // Content-Length. We must de-chunk it; otherwise the body still
            // carries the hex chunk-size framing and fails to parse.
            if key.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            headers.push((key, value));
        }
    }

    let body = if chunked {
        dechunk(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok((status, headers, body))
}

/// Decode an HTTP/1.1 chunked transfer-encoding body: a sequence of
/// `<hex-size>[;chunk-ext]\r\n<data>\r\n` chunks ended by a `0\r\n` chunk
/// (trailers, if any, are ignored).
fn dechunk(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(data.len());
    loop {
        let nl = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("chunked: missing size CRLF")?;
        // Size is hex, up to an optional ';' introducing chunk extensions.
        let size_field = &data[..nl];
        let size_hex = size_field.split(|&b| b == b';').next().unwrap_or(size_field);
        let size_str = std::str::from_utf8(size_hex)
            .map_err(|_| "chunked: non-UTF-8 size")?
            .trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| "chunked: bad size")?;
        data = &data[nl + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size {
            return Err("chunked: truncated chunk data".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        // Consume the CRLF that terminates the chunk data.
        if data.len() >= 2 && &data[..2] == b"\r\n" {
            data = &data[2..];
        }
    }
    Ok(out)
}

// =========================================================================
//  RA-TLS custom certificate verifier
// =========================================================================

/// Wraps a standard [`WebPkiServerVerifier`] with additional RA-TLS
/// attestation checks. The TLS handshake is rejected if any check fails.
#[derive(Debug)]
struct RaTlsVerifier {
    /// Standard WebPKI chain verifier (root CA validation).
    inner: Arc<WebPkiServerVerifier>,
    /// Caller-provided attestation expectations.
    policy: RaTlsPolicy,
}

impl ServerCertVerifier for RaTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // 1. Standard certificate chain validation (issuer, expiry, signature).
        //    RA-TLS identity is the attestation quote, NOT the DNS/IP name: an
        //    attested peer's leaf (e.g. a vault's, dialed by IP) commonly carries
        //    no SAN, so a name mismatch is expected and ignored here. Every other
        //    chain failure still rejects the handshake.
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(_) => {}
            Err(Error::InvalidCertificate(
                CertificateError::NotValidForName
                | CertificateError::NotValidForNameContext { .. },
            )) => {}
            Err(e) => return Err(e),
        }

        // 2. Certificate-level RA-TLS checks: a v2 leaf (no evidence inside
        //    the certificate) and the expected configuration OIDs. The
        //    evidence itself is verified after the handshake (attest_exchange).
        verify_ratls_leaf(end_entity.as_ref(), &self.policy)
            .map_err(Error::General)?;

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

// =========================================================================
//  RA-TLS verification logic
// =========================================================================

/// Certificate-level RA-TLS checks, run inside the handshake: the leaf must be
/// a v2 leaf (no evidence inside the certificate) and carry the expected
/// configuration OIDs. Measurements, report_data, the attestation servers and
/// the dependency set are checked against the evidence after the handshake
/// ([`attest_exchange`]).
fn verify_ratls_leaf(der: &[u8], policy: &RaTlsPolicy) -> Result<(), String> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|_| "RA-TLS: failed to parse leaf certificate DER".to_string())?;
    if cert.extensions().iter().any(|ext| {
        let oid = ext.oid.to_id_string();
        oid == oids::SGX_QUOTE_OID_STR || oid == oids::TDX_QUOTE_OID_STR
    }) {
        return Err(
            "RA-TLS: v1 certificate (evidence inside the certificate) is not accepted by a v2 verifier"
                .into(),
        );
    }
    verify_expected_oids(&cert, &policy.expected_oids)
}

/// Trusted time, Unix seconds. No trusted time fails the RA-TLS exchange
/// closed (a 0 would make any quote_time look fresh or any leaf current).
fn now_unix() -> Result<u64, String> {
    enclave_os_common::ocall::get_current_time()
        .map_err(|_| "RA-TLS: no trusted time".to_string())
}

/// The RA-TLS v2 evidence exchange on an established connection, before any
/// application data: request the server's evidence in the policy's mode,
/// verify it, and present our own evidence when the server requires it.
async fn attest_exchange(
    net: &mut Transport,
    tls_conn: &mut ClientConnection,
    policy: &RaTlsPolicy,
    identity: Option<&Arc<IdentityClientAuth>>,
) -> Result<(), String> {
    use crate::attest::{self, AttestationMode};

    let leaf_der: Vec<u8> = tls_conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| "RA-TLS: no peer certificate".to_string())?;
    let (_, cert) = X509Certificate::from_der(&leaf_der)
        .map_err(|_| "RA-TLS: failed to parse leaf certificate DER".to_string())?;
    let spki_der = enclave_os_common::quote::build_p256_spki_der(
        cert.public_key().subject_public_key.as_ref(),
    );

    let mode = match policy.report_data {
        ReportDataBinding::ChallengeResponse => AttestationMode::Challenge,
        ReportDataBinding::Deterministic => AttestationMode::Deterministic,
    };
    let mut req = attest::AttestRequest {
        v: attest::PROTOCOL_VERSION,
        mode: mode.as_str().to_string(),
        leaf: attest::leaf_id(&spki_der),
        context: None,
        tee: None,
        quote: None,
        gpu_evidence: None,
        quote_time: None,
    };
    let mut context = None;
    let mut hctx = None;
    if mode == AttestationMode::Challenge {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut ctx = [0u8; attest::CONTEXT_LEN];
        SystemRandom::new()
            .fill(&mut ctx)
            .map_err(|_| "RA-TLS: rng (context)".to_string())?;
        let h = tls_conn
            .export_keying_material([0u8; attest::HCTX_LEN], attest::EXPORTER_LABEL_SERVER, Some(&ctx))
            .map_err(|e| format!("RA-TLS: exporter: {e}"))?;
        req.context = Some(attest::b64_encode(&ctx));
        context = Some(ctx);
        hctx = Some(h);
    }
    let body = serde_json::to_vec(&req).map_err(|e| format!("RA-TLS: attest request: {e}"))?;
    let (status, resp_body) = http_round_trip(net, tls_conn, attest::ATTEST_PATH, &body).await?;
    if status == 404 {
        return Err("RA-TLS: server has no v2 evidence endpoint (/__privasys/attest)".into());
    }
    if status != 200 {
        return Err(format!(
            "RA-TLS: attest failed ({status}): {}",
            String::from_utf8_lossy(&resp_body).trim()
        ));
    }
    let (ev, client_context) =
        attest::parse_response(&resp_body, mode, context, hctx, now_unix()? as i64)?;
    verify_evidence(&cert, &spki_der, &ev, policy)?;

    if let Some(cc) = client_context {
        let identity = identity.ok_or_else(|| {
            "RA-TLS: server requires client evidence but this policy presents no identity".to_string()
        })?;
        present_client_evidence(net, tls_conn, identity, cc).await?;
    }
    Ok(())
}

/// Verify a server's evidence against the policy: evidence family, measurement
/// registers, report_data predicted from the leaf key and the evidence (never
/// taken from the peer), the attested dependency set, then the attestation
/// servers (signature chain, TCB).
fn verify_evidence(
    cert: &X509Certificate<'_>,
    spki_der: &[u8],
    ev: &crate::attest::Evidence,
    policy: &RaTlsPolicy,
) -> Result<(), String> {
    #[cfg(feature = "mock")]
    let is_mock = ev.quote.starts_with(MOCK_PREFIX);
    #[cfg(not(feature = "mock"))]
    let is_mock = false;

    match (policy.tee, ev.tee.as_str()) {
        (TeeType::Sgx, "sgx") | (TeeType::Tdx, "tdx") | (TeeType::Tdx, "tdx-gpu") => {}
        (t, got) => return Err(format!("RA-TLS: expected {t:?} evidence, got {got:?}")),
    }

    let mut peer_mrenclave: Option<[u8; 32]> = None;
    let mut peer_mrtd: Option<[u8; 48]> = None;
    if !is_mock {
        let actual: Vec<u8> = match policy.tee {
            TeeType::Sgx => {
                let q = parse_quote3(&ev.quote)?;
                verify_sgx_measurements(&q, policy)?;
                peer_mrenclave = Some(q.report_body.mr_enclave.m);
                q.report_body.report_data.d.to_vec()
            }
            TeeType::Tdx => {
                let q = parse_quote4(&ev.quote)?;
                verify_tdx_measurements(&q, policy)?;
                peer_mrtd = Some(q.report_body.mr_td.m);
                q.report_body.report_data.d.to_vec()
            }
        };
        let expected = crate::attest::expected_report_data(spki_der, ev)?;
        if actual != expected {
            return Err(format!(
                "RA-TLS: report_data mismatch ({} mode): the evidence does not commit to this leaf and connection",
                ev.mode.as_str()
            ));
        }
        if let Some(ref deps) = policy.dependencies {
            verify_dependencies(cert, policy.tee, peer_mrenclave, peer_mrtd, deps)?;
        }
    }

    let verdicts =
        crate::attestation::verify_quote_statuses(&ev.quote, &policy.attestation_servers)?;
    for v in &verdicts {
        if !crate::attestation::tcb_status_acceptable(
            &v.tcb_status,
            policy.acceptable_tcb_statuses.as_deref(),
        ) {
            return Err(format!(
                "peer platform TCB status {:?} not acceptable under policy",
                v.tcb_status
            ));
        }
    }
    Ok(())
}

/// Answer a server that requires client evidence: quote our presented
/// identity's key with the server's client context and this connection's
/// client exporter value, through the registered signer.
async fn present_client_evidence(
    net: &mut Transport,
    tls_conn: &mut ClientConnection,
    identity: &Arc<IdentityClientAuth>,
    client_context: [u8; crate::attest::CONTEXT_LEN],
) -> Result<(), String> {
    use crate::attest;
    let signer = *CLIENT_CERT_SIGNER
        .get()
        .ok_or_else(|| "RA-TLS: no client identity signer registered".to_string())?;
    let leaf = identity
        .presented_leaf()
        .ok_or_else(|| "RA-TLS: no client identity was presented in the handshake".to_string())?;
    let (_, cert) = X509Certificate::from_der(&leaf)
        .map_err(|_| "RA-TLS: failed to parse our identity leaf".to_string())?;
    let spki_der = enclave_os_common::quote::build_p256_spki_der(
        cert.public_key().subject_public_key.as_ref(),
    );
    let hctx = tls_conn
        .export_keying_material([0u8; attest::HCTX_LEN], attest::EXPORTER_LABEL_CLIENT, Some(&client_context))
        .map_err(|e| format!("RA-TLS: exporter: {e}"))?;
    let rd = attest::client_report_data(&spki_der, &client_context, &hctx, None);
    let quote = signer
        .evidence(&rd)
        .ok_or_else(|| "RA-TLS: client evidence declined by the signer".to_string())?;
    let msg = attest::AttestRequest {
        v: attest::PROTOCOL_VERSION,
        mode: "present".to_string(),
        leaf: String::new(),
        context: Some(attest::b64_encode(&client_context)),
        tee: Some("sgx".to_string()),
        quote: Some(attest::b64_encode(&quote)),
        gpu_evidence: None,
        quote_time: Some(attest::format_quote_time(now_unix()? as i64)),
    };
    let body = serde_json::to_vec(&msg).map_err(|e| format!("RA-TLS: present: {e}"))?;
    let (status, resp_body) = http_round_trip(net, tls_conn, attest::ATTEST_PATH, &body).await?;
    if status != 204 && status != 200 {
        return Err(format!(
            "RA-TLS: client evidence rejected ({status}): {}",
            String::from_utf8_lossy(&resp_body).trim()
        ));
    }
    Ok(())
}

/// One HTTP/1.1 POST and its response on the established connection, which
/// stays open for the application request that follows.
async fn http_round_trip(
    net: &mut Transport,
    tls_conn: &mut ClientConnection,
    path: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: enclave\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    {
        let mut writer = tls_conn.writer();
        writer
            .write_all(&request)
            .map_err(|e| format!("RA-TLS: attest write failed: {e}"))?;
    }
    flush_tls(net, tls_conn).map_err(|_| "RA-TLS: attest flush failed".to_string())?;

    let mut data: Vec<u8> = Vec::new();
    let mut net_buf = vec![0u8; 16384];
    let mut app_buf = vec![0u8; 16384];
    loop {
        if response_complete(&data) {
            break;
        }
        let n = match net.recv(&mut net_buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => return Err(format!("RA-TLS: attest read failed: {e}")),
        };
        let mut cursor = std::io::Cursor::new(&net_buf[..n]);
        while (cursor.position() as usize) < n {
            match tls_conn.read_tls(&mut cursor) {
                Ok(0) => break,
                Ok(_) => {
                    tls_conn
                        .process_new_packets()
                        .map_err(|e| format!("TLS error: {:?}", e))?;
                    loop {
                        match tls_conn.reader().read(&mut app_buf) {
                            Ok(0) => break,
                            Ok(m) => data.extend_from_slice(&app_buf[..m]),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(_) => break,
                        }
                    }
                }
                Err(e) => return Err(format!("read_tls error: {:?}", e)),
            }
        }
        if data.len() > crate::attest::MAX_MESSAGE + 4096 {
            return Err("RA-TLS: attest response too large".into());
        }
    }
    let (status, _headers, body) = parse_http_response(&data)?;
    Ok((status, body))
}

/// Whether `data` holds a complete HTTP/1.1 response (headers and, when a
/// Content-Length is announced, the whole body).
fn response_complete(data: &[u8]) -> bool {
    let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&data[..pos]);
    let mut content_length = 0usize;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    data.len() >= pos + 4 + content_length
}


/// Verify expected configuration OIDs in the certificate.
///
/// For each [`ExpectedOid`] in the policy the function locates the
/// corresponding X.509 extension by its dotted-string OID, extracts the raw
/// value, and compares it byte-for-byte against `expected_value`.
///
/// Returns `Err` when:
/// - A required OID is missing from the certificate.
/// - The value for a present OID does not match the expected value.
fn verify_expected_oids(
    cert: &X509Certificate<'_>,
    expected: &[ExpectedOid],
) -> Result<(), String> {
    for exp in expected {
        let ext = cert
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == exp.oid)
            .ok_or_else(|| {
                format!(
                    "RA-TLS: expected OID {} not found in certificate",
                    exp.oid
                )
            })?;

        if ext.value != exp.expected_value.as_slice() {
            return Err(format!(
                "RA-TLS: OID {} value mismatch (got {} bytes, expected {} bytes)",
                exp.oid,
                ext.value.len(),
                exp.expected_value.len(),
            ));
        }
    }

    Ok(())
}

// =========================================================================
//  Quote parsing — directly via sgx_types #[repr(C, packed)] structs
// =========================================================================

/// Parse raw bytes into an SGX DCAP v3 `Quote3` (QuoteHeader + ReportBody).
fn parse_quote3(data: &[u8]) -> Result<Quote3, String> {
    if data.len() < mem::size_of::<Quote3>() {
        return Err(format!(
            "RA-TLS: SGX quote too short ({} bytes, need >= {})",
            data.len(),
            mem::size_of::<Quote3>(),
        ));
    }
    // SAFETY: Quote3 is #[repr(C, packed)] (alignment 1). Length validated above.
    Ok(unsafe { core::ptr::read_unaligned(data.as_ptr() as *const Quote3) })
}

/// Parse raw bytes into a TDX DCAP v4 `Quote4` (Quote4Header + Report2Body).
fn parse_quote4(data: &[u8]) -> Result<Quote4, String> {
    if data.len() < mem::size_of::<Quote4>() {
        return Err(format!(
            "RA-TLS: TDX quote too short ({} bytes, need >= {})",
            data.len(),
            mem::size_of::<Quote4>(),
        ));
    }
    // SAFETY: Quote4 is #[repr(C, packed)] (alignment 1). Length validated above.
    Ok(unsafe { core::ptr::read_unaligned(data.as_ptr() as *const Quote4) })
}

// =========================================================================
//  Measurement verification — typed field access via sgx_types
// =========================================================================

/// Verify SGX measurements (MRENCLAVE, MRSIGNER) from the parsed `Quote3`.
/// Enforce the attested cross-enclave dependency set (fail closed).
///
/// The dependency set is the runtime-owned OID 6.1 encoding sealed with the
/// calling app. If the peer presents an app-id (OID 3.6) that this set pins as a
/// dependency, the peer MUST satisfy that entry: its measurement register matches
/// one of the entry's allowed measurements AND every required OID is present
/// verbatim. A peer whose app-id is not a declared dependency passes through
/// (governed only by the ordinary policy) — so an app's non-dependency egress is
/// unaffected, while a connection to a declared dependency can never land on a
/// rogue build even if the app's own policy is weak.
fn verify_dependencies(
    cert: &X509Certificate<'_>,
    tee: TeeType,
    peer_mrenclave: Option<[u8; 32]>,
    peer_mrtd: Option<[u8; 48]>,
    deps: &[u8],
) -> Result<(), String> {
    use enclave_os_common::dependencies::{decode_dependency_set, DepMeasurement};

    let set = decode_dependency_set(deps)
        .map_err(|e| format!("RA-TLS: invalid pinned dependency set: {e}"))?;
    if set.entries.is_empty() {
        return Ok(());
    }

    // The peer's app-id (raw bytes) identifies which enclave it claims to be.
    let peer_app_id = ext_value(cert, oids::APP_ID_OID_STR);
    let Some(peer_app_id) = peer_app_id else {
        // No app-id: the peer cannot be matched to a declared dependency, so the
        // ordinary policy already governed this connection.
        return Ok(());
    };

    for entry in &set.entries {
        if !entry_pins_app_id(entry, peer_app_id) {
            continue;
        }
        // This entry is about the peer's app — enforce it, fail closed.
        let measurement_ok = entry.measurements.iter().any(|m| match m {
            DepMeasurement::Sgx(h) => {
                tee == TeeType::Sgx
                    && peer_mrenclave
                        .map(|mre| enclave_os_common::hex::hex_decode(h) == Some(mre.to_vec()))
                        .unwrap_or(false)
            }
            DepMeasurement::Tdx { mrtd, .. } => {
                tee == TeeType::Tdx
                    && peer_mrtd
                        .map(|t| enclave_os_common::hex::hex_decode(mrtd) == Some(t.to_vec()))
                        .unwrap_or(false)
            }
        });
        if !measurement_ok {
            return Err(format!(
                "RA-TLS: dependency {} measurement not pinned (fail closed)",
                entry.app_id
            ));
        }
        for (oid, val) in &entry.required_oids {
            match ext_value(cert, oid) {
                Some(v) if v == val.as_slice() => {}
                _ => {
                    return Err(format!(
                        "RA-TLS: dependency {} required OID {} mismatch (fail closed)",
                        entry.app_id, oid
                    ));
                }
            }
        }
        return Ok(());
    }
    // The peer's app-id is not a declared dependency.
    Ok(())
}

/// Raw value bytes of the cert extension with the given dotted-string OID.
fn ext_value<'a>(cert: &'a X509Certificate<'_>, oid: &str) -> Option<&'a [u8]> {
    cert.extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == oid)
        .map(|e| e.value)
}

/// Whether a dependency entry pins the given peer app-id (raw bytes). Matches
/// either the entry's OID-3.6 required value or the entry's app-id parsed as a
/// dashed UUID.
fn entry_pins_app_id(
    entry: &enclave_os_common::dependencies::DependencyEntry,
    peer_app_id: &[u8],
) -> bool {
    // 1. An explicit OID 3.6 pin in required_oids (the raw app-id bytes).
    for (oid, val) in &entry.required_oids {
        if oid == oids::APP_ID_OID_STR {
            return val.as_slice() == peer_app_id;
        }
    }
    // 2. entry.app_id compared as raw bytes (matches the SDK, which compares the
    //    OID 3.6 value decoded as a string against app_id).
    if entry.app_id.as_bytes() == peer_app_id {
        return true;
    }
    // 3. entry.app_id as a dashed UUID (undashed hex → 16 bytes).
    let undashed: String = entry.app_id.chars().filter(|c| *c != '-').collect();
    matches!(enclave_os_common::hex::hex_decode(&undashed), Some(b) if b == peer_app_id)
}

fn verify_sgx_measurements(quote: &Quote3, policy: &RaTlsPolicy) -> Result<(), String> {
    if let Some(expected) = &policy.mr_enclave {
        if quote.report_body.mr_enclave.m != *expected {
            return Err("RA-TLS: MRENCLAVE mismatch".to_string());
        }
    }
    if let Some(expected) = &policy.mr_signer {
        if quote.report_body.mr_signer.m != *expected {
            return Err("RA-TLS: MRSIGNER mismatch".to_string());
        }
    }
    Ok(())
}

/// Verify TDX measurements (MRTD) from the parsed `Quote4`.
fn verify_tdx_measurements(quote: &Quote4, policy: &RaTlsPolicy) -> Result<(), String> {
    if let Some(expected) = &policy.mr_td {
        if quote.report_body.mr_td.m != *expected {
            return Err("RA-TLS: MRTD mismatch".to_string());
        }
    }
    Ok(())
}

// =========================================================================
//  ReportData verification — deterministic & challenge-response
// =========================================================================


#[cfg(test)]
mod redaction_tests {
    use super::HttpResponse;

    #[test]
    fn response_debug_never_discloses_protected_material() {
        let response = HttpResponse {
            status: 200,
            headers: vec![("Set-Cookie".into(), "private-session-cookie".into())],
            body: b"private-body".to_vec(),
        };
        let debug = format!("{response:?}");
        assert!(!debug.contains("private-session-cookie"));
        assert!(!debug.contains("private-body"));
        assert!(!debug.contains("Set-Cookie"));
    }
}

// =========================================================================
//  TLS reachability probe
// =========================================================================

/// Accepts any server certificate: a reachability probe reads what it is
/// served, it does not trust it. The handshake signature is still checked,
/// against the leaf's raw key (webpki would refuse a leaf with an unknown
/// critical extension, which the TLS-ALPN-01 certificate carries).
#[derive(Debug)]
struct AnyLeaf;

impl ServerCertVerifier for AnyLeaf {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("tls 1.2 not offered".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let (_, leaf) = X509Certificate::from_der(cert.as_ref())
            .map_err(|_| Error::General("unparsable leaf".into()))?;
        let spki = rustls::pki_types::SubjectPublicKeyInfoDer::from(leaf.tbs_certificate.subject_pki.raw.to_vec());
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &spki,
            dss,
            &default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// Connects to `host:port` with SNI `host` and exactly `alpn`, completes a
/// TLS 1.3 handshake, and returns the server's leaf certificate (DER) and
/// the negotiated protocol. Sends no application data and trusts nothing it
/// is served: it answers "what does this name serve on this protocol", as a
/// TLS-ALPN-01 validator would see it.
pub fn tls_probe(host: &str, port: u16, alpn: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>), String> {
    poll_to_completion(tls_probe_inner(host, port, alpn, false))
}

/// [`tls_probe`] for code running in a request task: the network waits
/// suspend the task, so the enclave keeps serving (including, through the
/// platform gateway, the very connection being probed).
pub async fn tls_probe_async(host: &str, port: u16, alpn: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>), String> {
    tls_probe_inner(host, port, alpn, true).await
}

async fn tls_probe_inner(
    host: &str,
    port: u16,
    alpn: &[u8],
    async_io: bool,
) -> Result<(Vec<u8>, Option<Vec<u8>>), String> {
    let mut config = ClientConfig::builder_with_details(Arc::new(default_provider()), Arc::new(TrustedTime))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("probe config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyLeaf))
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    let server_name = ServerName::try_from(host.to_string()).map_err(|_| "invalid server name".to_string())?;
    let mut conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("probe init: {e}"))?;
    let mut net = Transport::connect(host, port, async_io)?;
    let result = tls_handshake(&mut net, &mut conn).await.and_then(|()| {
        let leaf = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec())
            .ok_or_else(|| "no certificate served".to_string())?;
        Ok((leaf, conn.alpn_protocol().map(|p| p.to_vec())))
    });
    net.close();
    result
}
