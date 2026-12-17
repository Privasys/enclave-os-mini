// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Remote attestation server verification.
//!
//! Sends raw attestation quotes to one or more attestation servers for
//! cryptographic verification (signature chain, TCB status, platform
//! identity).  Both the vault module (server-side mutual RA-TLS) and the
//! egress client (client-side RA-TLS) use this module to ensure that
//! remote quotes are genuine and not forged by a malicious host.
//!
//! The Privasys attestation server is TEE-agnostic: it supports Intel SGX,
//! Intel TDX, AMD SEV-SNP, NVIDIA Confidential Computing, and ARM CCA
//! attestation evidence.  The same `verify_quote` API works regardless of
//! the underlying hardware.
//!
//! ## Protocol
//!
//! Each attestation server exposes a JSON endpoint:
//!
//! **Request** — `POST` with `Content-Type: application/json`:
//!
//! ```json
//! { "quote": "<base64-encoded raw attestation quote>" }
//! ```
//!
//! **Response** — `200 OK` with JSON body:
//!
//! ```json
//! {
//!   "success": true,
//!   "status": "OK",
//!   "teeType": "SGX",
//!   "mrenclave": "aabbccdd...",
//!   "mrsigner": "11223344..."
//! }
//! ```
//!
//! When `success` is `false`, the `error` field contains the reason.
//!
//! ## Multi-server verification
//!
//! Callers can specify multiple attestation server URLs.  The quote is
//! sent to **every** server, and **all** must return `{ "success": true }`.
//! This supports multi-party trust: the enclave operator and the secret
//! owner can each run their own verification infrastructure.
//!
//! ## Configuration
//!
//! Attestation server URLs and bearer tokens are managed centrally by
//! the enclave core (see [`enclave_os_common::attestation_servers`]).
//! The URL list is hashed into the config Merkle tree and exposed via
//! a dedicated X.509 OID (`1.3.6.1.4.1.65230.2.3`), making the
//! configuration auditable by remote verifiers.  Other modules (e.g. the
//! vault) access the configured servers via
//! [`enclave_os_common::attestation_servers::server_urls()`].

use std::string::String;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use serde::Deserialize;

use crate::client;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/// Mock attestation quote prefix (used in development / test builds).
/// Only available when the `mock` feature is enabled.
#[cfg(feature = "mock")]
const MOCK_PREFIX: &[u8] = b"MOCK_QUOTE:";

// ---------------------------------------------------------------------------
//  Response type
// ---------------------------------------------------------------------------

/// JSON response returned by an attestation verification server.
#[derive(Debug, Clone, Deserialize)]
pub struct VerifyResponse {
    /// Whether the quote passed full attestation verification.
    pub success: bool,

    /// Verification status string (e.g. `"OK"`, `"TCB_OUT_OF_DATE"`).
    #[serde(default)]
    pub status: String,

    /// Detected TEE type (`"SGX"`, `"TDX"`, `"SEV-SNP"`, etc.).
    #[serde(default, rename = "teeType")]
    pub tee_type: String,

    /// Hex-encoded MRENCLAVE (SGX) extracted by the server.
    #[serde(default)]
    pub mrenclave: String,

    /// Hex-encoded MRSIGNER (SGX) extracted by the server.
    #[serde(default)]
    pub mrsigner: String,

    /// Intel platform TCB status derived by the server from PCS collateral
    /// (e.g. `"UpToDate"`, `"SWHardeningNeeded"`,
    /// `"ConfigurationAndSWHardeningNeeded"`, `"Revoked"`). Empty when the
    /// server did not run the TCB check (older server, or TCB reporting off).
    #[serde(default, rename = "tcbStatus")]
    pub tcb_status: String,

    /// The hardware identity the server read from the verified evidence
    /// (absent from older servers).
    #[serde(default)]
    pub platform: Option<PlatformIdentity>,

    /// Error description when `success` is `false`.
    #[serde(default)]
    pub error: String,
}

// ---------------------------------------------------------------------------
//  Public API
// ---------------------------------------------------------------------------

/// Decide whether a reported Intel platform TCB status is acceptable under an
/// optional acceptable-status policy.
///
///   - empty status (the server did not derive one — older server, or TCB
///     reporting off) → accepted, for compatibility;
///   - `"Revoked"` → NEVER accepted, policy or not (a revoked TCB is
///     known-broken, not merely behind — nothing legitimate runs on it);
///   - `acceptable` is `None` (policy predates TCB enforcement / opted out)
///     → accepted: enforcement is opt-in so that rolling this build out does
///     not reject fleets whose policies have not yet been updated;
///   - `acceptable` is `Some`: the secure floor (`"UpToDate"`,
///     `"SWHardeningNeeded"`) always passes, anything else must be listed
///     (`Some(&[])` = strict floor-only).
pub fn tcb_status_acceptable(status: &str, acceptable: Option<&[String]>) -> bool {
    if status.is_empty() {
        return true;
    }
    if status == "Revoked" {
        return false;
    }
    let Some(set) = acceptable else {
        return true;
    };
    if status == "UpToDate" || status == "SWHardeningNeeded" {
        return true;
    }
    set.iter().any(|s| s == status)
}

/// Verify a raw attestation quote against one or more attestation servers.
///
/// The quote is base64-encoded and POSTed as JSON to each server URL.
/// **All** servers must return `success: true` for verification to pass.
///
/// The attestation server is TEE-agnostic — it auto-detects the quote
/// format (SGX, TDX, SEV-SNP, etc.) and performs the appropriate
/// cryptographic verification (signature chain, TCB status, platform
/// identity).
///
/// # Returns
///
/// * `Ok(())` when:
///   - `attestation_servers` is empty (verification skipped), or
///   - `evidence` starts with `MOCK_QUOTE:` (only with `mock` feature), or
///   - every server confirmed the quote.
///
/// * `Err(String)` when:
///   - the egress root CA store is not initialised,
///   - any attestation server is unreachable, or
///   - any server returns `success: false`.
///
/// # Example
///
/// ```rust,ignore
/// use enclave_os_egress::attestation;
///
/// // Use the globally configured attestation servers
/// let servers = enclave_os_common::attestation_servers::server_urls();
/// attestation::verify_quote(&raw_quote_bytes, &servers)?;
/// ```
pub fn verify_quote(
    evidence: &[u8],
    attestation_servers: &[String],
) -> Result<(), String> {
    verify_quote_statuses(evidence, attestation_servers).map(|_| ())
}

/// Like [`verify_quote`], but returns each server's full [`VerifyResponse`]
/// so the caller can apply policy to reported fields beyond pass/fail — in
/// particular the Intel `tcbStatus` (the vault enforces an acceptable-TCB
/// set per attestation profile). Returns an empty vec when verification was
/// skipped (no servers configured, or a mock quote in dev/test builds).
pub fn verify_quote_statuses(
    evidence: &[u8],
    attestation_servers: &[String],
) -> Result<Vec<VerifyResponse>, String> {
    verify_quote_for_platforms(evidence, attestation_servers, &[])
}

/// Like [`verify_quote_statuses`], with a hardware allow-list sent to every
/// server as `allowedPlatformIds` when non-empty (the server then refuses a
/// quote from any other machine). The caller still checks each reported
/// identity itself with [`platform_allowed`].
pub fn verify_quote_for_platforms(
    evidence: &[u8],
    attestation_servers: &[String],
    allowed_platform_ids: &[String],
) -> Result<Vec<VerifyResponse>, String> {
    // Nothing to verify when no servers are configured.
    if attestation_servers.is_empty() {
        return Ok(Vec::new());
    }

    // Mock quotes are used in dev/test — skip verification.
    #[cfg(feature = "mock")]
    if evidence.starts_with(MOCK_PREFIX) {
        return Ok(Vec::new());
    }

    // The compiled web roots, never the host's egress CA bundle: a CA the
    // host added there must not be able to answer for an attestation server.
    let store = client::mozilla_root_store();

    // Base64-encode the raw quote for the JSON request body.
    let quote_b64 = STANDARD.encode(evidence);
    let body = if allowed_platform_ids.is_empty() {
        format!(r#"{{"quote":"{}"}}"#, quote_b64)
    } else {
        serde_json::json!({"quote": quote_b64, "allowedPlatformIds": allowed_platform_ids}).to_string()
    };

    let mut responses = Vec::with_capacity(attestation_servers.len());
    for server_url in attestation_servers {
        // Look up an optional bearer token from core attestation server config.
        let token = enclave_os_common::attestation_servers::token_for(server_url);
        let auth_header = token.as_deref().map(|t| {
            // Allocate the full header value; the client sends it verbatim.
            format!("Bearer {}", t)
        });

        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        if let Some(auth) = auth_header.as_deref() {
            headers.push(("Authorization".to_string(), auth.to_string()));
        }

        let mut timings = client::FetchTimings::default();
        let fetched = client::https_fetch_timed(
            "POST",
            server_url,
            &headers,
            Some(body.as_bytes()),
            store,
            None, // Standard HTTPS — the attestation server is not behind RA-TLS.
            &mut timings,
        );
        // One line per outbound call: the host and where the time went,
        // never the evidence or the request.
        let host = client::parse_url(server_url).map(|(h, _, _)| h).unwrap_or_default();
        let status = fetched.as_ref().map(|r| r.status.to_string()).unwrap_or_else(|_| "error".into());
        enclave_os_common::enclave_log_info!(
            "attestation server {}: status={} connect={}ms tls={}ms headers={}ms total={}ms",
            host,
            status,
            timings.connect_ms,
            timings.tls_ms,
            timings.headers_ms,
            timings.total_ms
        );
        let resp = fetched.map_err(|e| {
            format!(
                "attestation server request to {} failed: {}",
                server_url, e
            )
        })?;

        let result: VerifyResponse =
            serde_json::from_slice(&resp.body).map_err(|e| {
                format!(
                    "invalid JSON response from attestation server {}: {}",
                    server_url, e
                )
            })?;

        if !result.success {
            return Err(format!(
                "attestation verification failed at {}: {} — {}",
                server_url, result.status, result.error
            ));
        }
        responses.push(result);
    }

    Ok(responses)
}

/// A platform's hardware identity, as the attestation server reports it.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct PlatformIdentity {
    #[serde(default)]
    pub ppid: String,
    #[serde(default, rename = "platformInstanceId")]
    pub platform_instance_id: String,
    #[serde(default, rename = "chipId")]
    pub chip_id: String,
}

impl PlatformIdentity {
    /// The identifier an allow-list entry is matched against, lower case: the
    /// Platform Instance ID, else the PPID, else the CHIP_ID (the server's
    /// own rule). `None` when nothing identifies the platform.
    pub fn id(&self) -> Option<String> {
        [&self.platform_instance_id, &self.ppid, &self.chip_id]
            .into_iter()
            .find(|s| !s.is_empty())
            .map(|s| s.to_lowercase())
    }
}

/// Whether every server's verdict names a platform on `allowed` (lower-case
/// hex). An empty list allows any platform. With a list, no verdicts (no
/// server, or a mock quote) or a verdict without an identity is refused: it
/// never falls back to "no check".
pub fn platform_allowed(verdicts: &[VerifyResponse], allowed: &[String]) -> Result<(), String> {
    if allowed.is_empty() {
        return Ok(());
    }
    if verdicts.is_empty() {
        return Err("hardware pinning: no attestation server verified the platform".into());
    }
    for v in verdicts {
        match v.platform.as_ref().and_then(PlatformIdentity::id) {
            Some(id) if allowed.iter().any(|a| *a == id) => {}
            Some(id) => return Err(format!("hardware pinning: platform {id} is not allowed")),
            None => {
                return Err("hardware pinning: the attestation server reported no platform identity".into())
            }
        }
    }
    Ok(())
}
