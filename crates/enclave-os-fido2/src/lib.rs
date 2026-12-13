// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! **FIDO2** — WebAuthn authenticator module for enclave-os.
//!
//! This module implements server-side FIDO2/WebAuthn registration and
//! authentication ceremonies inside the SGX enclave.  It pairs with the
//! Privasys Wallet mobile app, which acts as the FIDO2 authenticator.
//!
//! ## Architecture
//!
//! ```text
//! Phone (Privasys Wallet)
//!   ├─ RA-TLS connect + attestation verification
//!   ├─ POST /fido2/register/begin     → challenge
//!   ├─ POST /fido2/register/complete  → store credential
//!   ├─ POST /fido2/authenticate/begin → challenge
//!   └─ POST /fido2/authenticate/complete → verify signature
//!
//! Enclave (this module)
//!   ├─ Challenge generation (in-memory, TTL 5min)
//!   ├─ Credential storage (sealed KV, MRENCLAVE-bound)
//!   ├─ Session token issuance (in-memory, for browser auth)
//!   └─ AAGUID enforcement (only Privasys Wallet accepted)
//! ```
//!
//! ## Auth model
//!
//! After a successful FIDO2 ceremony:
//! - **Phone**: the RA-TLS session is marked as FIDO2-authenticated
//!   via `RaTlsSession.fido2_identity` (no token needed — TLS IS the
//!   authenticated channel)
//! - **Browser**: an opaque session token is issued and relayed to the
//!   browser via the auth broker. The browser sends it as
//!   `Authorization: Bearer <token>`.
//!
//! The existing OIDC JWT path remains unchanged. FIDO2 session tokens
//! and OIDC JWTs are parallel auth mechanisms.

pub mod challenge;
pub mod credentials;
pub mod handle;
pub mod sessions;
pub mod types;
pub mod webauthn;

pub use handle::{is_runtime_handle, new_runtime_handle, RUNTIME_HANDLE_PREFIX};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use enclave_os_common::modules::{ConfigLeaf, EnclaveModule, ModuleOid, RequestContext};
use enclave_os_common::protocol::{Request, Response};

use crate::challenge::Ceremony;
use crate::types::*;

// ---------------------------------------------------------------------------
//  Fido2Module
// ---------------------------------------------------------------------------

/// Enclave module implementing FIDO2/WebAuthn server-side ceremonies.
pub struct Fido2Module {
    /// Relying party ID (typically the app's SNI hostname).
    rp_id: String,
    /// Relying party display name.
    rp_name: String,
}

impl Fido2Module {
    /// Construct the FIDO2 module with this build's relying party and
    /// AAGUID allowlist (`platform_profile`). Refused when the stored
    /// credentials belong to another relying party.
    pub fn new(rp_id: String, rp_name: String, aaguid_allowlist: &[String]) -> Result<Self, String> {
        challenge::init();
        sessions::init();
        credentials::pin_rp_id(&rp_id)?;
        match credentials::init_aaguid_allowlist(aaguid_allowlist) {
            Ok(true) => {
                #[cfg(feature = "sgx")]
                enclave_os_common::enclave_log_info!("FIDO2: replaced a stored AAGUID allowlist with the build's");
            }
            Ok(false) => {}
            Err(e) => return Err(format!("FIDO2: install the AAGUID allowlist: {e}")),
        }
        Ok(Self { rp_id, rp_name })
    }
}

impl EnclaveModule for Fido2Module {
    fn name(&self) -> &str {
        "fido2"
    }

    fn config_leaves(&self) -> Vec<ConfigLeaf> {
        vec![ConfigLeaf { name: "fido2.rp_id".into(), data: Some(self.rp_id.clone().into_bytes()) }]
    }

    fn custom_oids(&self) -> Vec<ModuleOid> {
        let h = ring::digest::digest(&ring::digest::SHA256, self.rp_id.as_bytes());
        vec![ModuleOid { oid: enclave_os_common::oids::FIDO2_RP_HASH_OID, value: h.as_ref().to_vec() }]
    }

    fn handle(&self, req: &Request, ctx: &RequestContext) -> Option<Response> {
        let data = match req {
            Request::Data(d) => d,
            _ => return None,
        };

        // Try to parse as Fido2Request — if it doesn't parse, this Data
        // isn't for us; let another module try.
        let fido2_req: Fido2Request = match serde_json::from_slice(data) {
            Ok(r) => r,
            Err(_) => return None,
        };

        let fido2_resp = match fido2_req {
            Fido2Request::RegisterBegin {
                user_name,
                user_handle,
                session_id,
            } => self.handle_register_begin(&user_name, &user_handle, session_id, ctx),

            Fido2Request::RegisterComplete {
                challenge,
                id: credential_id,
                raw_id: _,
                response: resp_body,
                push_token,
            } => self.handle_register_complete(
                &challenge,
                &resp_body.attestation_object,
                &resp_body.client_data_json,
                &credential_id,
                push_token,
                ctx,
            ),

            Fido2Request::AuthenticateBegin {
                credential_id,
                session_id,
            } => self.handle_authenticate_begin(credential_id.as_deref(), session_id, ctx),

            Fido2Request::AuthenticateComplete {
                challenge,
                id: credential_id,
                raw_id: _,
                response: resp_body,
            } => self.handle_authenticate_complete(
                &challenge,
                &credential_id,
                &resp_body.authenticator_data,
                &resp_body.signature,
                &resp_body.client_data_json,
                ctx,
            ),
        };

        match serde_json::to_vec(&fido2_resp) {
            Ok(bytes) => Some(Response::Data(bytes)),
            Err(e) => Some(Response::Error(
                format!("fido2: serialise response: {e}").into_bytes(),
            )),
        }
    }
}

// ---------------------------------------------------------------------------
//  Request handlers
// ---------------------------------------------------------------------------

impl Fido2Module {
    /// Handle `register/begin`: generate challenge + creation options.
    fn handle_register_begin(
        &self,
        user_name: &str,
        user_handle: &str,
        session_id: Option<String>,
        ctx: &RequestContext,
    ) -> Fido2Response {
        let now = match current_time_secs() {
            Ok(t) => t,
            Err(e) => return Fido2Response::Error { error: e },
        };

        // Only a signed-in user may add a credential to a handle, and only
        // to its own. Every other registration creates a new user whose
        // handle the enclave generates in its own namespace, so no caller
        // can choose a handle that names someone else.
        let extends_user = match ctx.fido2_user.as_deref() {
            Some(signed_in) if signed_in == user_handle && is_runtime_handle(signed_in) => true,
            Some(_) | None => false,
        };
        let generated;
        let user_handle: &str = if extends_user {
            user_handle
        } else {
            if !handle::allow_new_user(now) {
                return Fido2Response::Error { error: "too many new users; try again in a minute".into() };
            }
            generated = match new_runtime_handle() {
                Ok(h) => h,
                Err(e) => return Fido2Response::Error { error: e },
            };
            &generated
        };
        if let Err(e) = validate_user_handle(user_handle) {
            return Fido2Response::Error { error: e };
        }

        let challenge = match challenge::create_challenge(
            now,
            challenge::PendingCeremony {
                browser_session_id: session_id,
                ceremony: Ceremony::Registration,
                user_handle: Some(user_handle.to_string()),
                user_name: Some(user_name.to_string()),
                app: ctx.app_name.clone(),
                extends_user,
            },
        ) {
            Ok(c) => c,
            Err(e) => return Fido2Response::Error { error: e },
        };

        Fido2Response::RegisterOptions {
            public_key: PublicKeyCreationOptions {
                challenge,
                rp: RelyingParty {
                    id: self.rp_id.clone(),
                    name: self.rp_name.clone(),
                },
                user: PublicKeyUser {
                    id: user_handle.to_string(),
                    name: user_name.to_string(),
                    display_name: user_name.to_string(),
                },
                pub_key_cred_params: vec![PubKeyCredParam {
                    cred_type: "public-key".into(),
                    alg: COSE_ALG_ES256,
                }],
                authenticator_selection: AuthenticatorSelection {
                    authenticator_attachment: "cross-platform".into(),
                    resident_key: "required".into(),
                    user_verification: "required".into(),
                },
                attestation: "direct".into(),
            },
        }
    }

    /// Handle `register/complete`: verify attestation, store credential.
    fn handle_register_complete(
        &self,
        challenge_b64: &str,
        attestation_object_b64: &str,
        client_data_json_b64: &str,
        credential_id_b64: &str,
        push_token: Option<String>,
        _ctx: &RequestContext,
    ) -> Fido2Response {
        let now = match current_time_secs() {
            Ok(t) => t,
            Err(e) => return Fido2Response::Error { error: e },
        };

        // 1. Consume the challenge (one-time use)
        let consumed =
            match challenge::consume_challenge(challenge_b64, now, Ceremony::Registration) {
                Ok(c) => c,
                Err(e) => return Fido2Response::Error { error: e },
            };

        // Session ID was stored at begin time
        let session_id = consumed.browser_session_id;
        let app = consumed.app;
        let extends_user = consumed.extends_user;
        let user_handle = consumed.user_handle.unwrap_or_default();
        let user_name = consumed.user_name.unwrap_or_default();
        if !is_runtime_handle(&user_handle) {
            return Fido2Response::Error { error: "registration has no enclave-issued user handle".into() };
        }

        // 2. Parse and verify clientDataJSON
        let (_client_data, _client_data_raw) = match webauthn::parse_client_data(
            client_data_json_b64,
            "webauthn.create",
            challenge_b64,
            &self.rp_id,
        ) {
            Ok(cd) => cd,
            Err(e) => return Fido2Response::Error { error: e },
        };

        // 3. Parse attestation object → extract authData
        let att_obj_bytes = match URL_SAFE_NO_PAD.decode(attestation_object_b64) {
            Ok(b) => b,
            Err(e) => return Fido2Response::Error { error: format!("attestation_object base64: {e}") },
        };

        let auth_data_bytes = match webauthn::parse_attestation_object(&att_obj_bytes) {
            Ok(ad) => ad,
            Err(e) => return Fido2Response::Error { error: e },
        };

        // 4. Parse authenticator data
        let auth_data = match webauthn::parse_authenticator_data(&auth_data_bytes) {
            Ok(ad) => ad,
            Err(e) => return Fido2Response::Error { error: e },
        };

        // 5. Verify flags: UP and UV must be set
        if !auth_data.user_present() {
            return Fido2Response::Error { error: "user not present".into() };
        }
        if !auth_data.user_verified() {
            return Fido2Response::Error { error: "user not verified".into() };
        }

        // 6. Extract attested credential data
        let attested = match auth_data.attested_credential {
            Some(ref ac) => ac,
            None => return Fido2Response::Error { error: "missing attested credential data".into() },
        };

        // 7. Verify rpIdHash
        let expected_rp_hash = webauthn::sha256(self.rp_id.as_bytes());
        if auth_data.rp_id_hash[..] != expected_rp_hash[..] {
            return Fido2Response::Error { error: "rpIdHash mismatch".into() };
        }

        // 8. Check AAGUID against allowlist
        match credentials::is_aaguid_allowed(&attested.aaguid) {
            Ok(true) => {}
            Ok(false) => {
                let hex: String = attested.aaguid.iter().map(|b| format!("{b:02x}")).collect();
                return Fido2Response::Error {
                    error: format!("authenticator AAGUID {hex} not in allowlist"),
                };
            }
            Err(e) => return Fido2Response::Error { error: e },
        }

        // 9. Extract P-256 public key from COSE key
        let public_key_raw = match webauthn::extract_p256_public_key(&attested.credential_public_key_cbor) {
            Ok(pk) => pk,
            Err(e) => return Fido2Response::Error { error: e },
        };

        // 10. Verify credential ID matches what the client reported
        let reported_cred_id = match URL_SAFE_NO_PAD.decode(credential_id_b64) {
            Ok(b) => b,
            Err(e) => return Fido2Response::Error { error: format!("credential_id base64: {e}") },
        };
        if attested.credential_id != reported_cred_id {
            return Fido2Response::Error { error: "credential ID mismatch".into() };
        }

        // 11. Store credential
        let aaguid_hex: String = attested.aaguid.iter().map(|b| format!("{b:02x}")).collect();
        let record = CredentialRecord {
            user_handle: user_handle.clone(),
            user_name,
            public_key_cose: URL_SAFE_NO_PAD.encode(&attested.credential_public_key_cbor),
            public_key_raw: URL_SAFE_NO_PAD.encode(&public_key_raw),
            aaguid: aaguid_hex,
            sign_count: auth_data.sign_count,
            created_at: now,
            rp_id: self.rp_id.clone(),
            push_token,
        };

        // A credential ID is never re-registered, and a handle that gained
        // credentials since begin is only extended by its signed-in user.
        if let Err(e) = credentials::store_new_credential(&record, credential_id_b64, extends_user) {
            return Fido2Response::Error { error: e };
        }

        // 12. Issue session token for browser (if session_id was provided at begin)
        let session_token = match session_id {
            Some(ref sid) => {
                match sessions::issue_token(now, &user_handle, &self.rp_id, credential_id_b64, sid, app) {
                    Ok(token) => Some(token),
                    Err(e) => return Fido2Response::Error { error: e },
                }
            }
            None => None,
        };

        Fido2Response::RegisterOk {
            status: "ok".into(),
            session_token,
        }
    }

    /// Handle `authenticate/begin`: generate challenge.
    fn handle_authenticate_begin(
        &self,
        credential_id_b64: Option<&str>,
        session_id: Option<String>,
        ctx: &RequestContext,
    ) -> Fido2Response {
        let now = match current_time_secs() {
            Ok(t) => t,
            Err(e) => return Fido2Response::Error { error: e },
        };

        // The hint is echoed back in allowCredentials; a credential ID is
        // far shorter than this.
        if credential_id_b64.map_or(false, |c| c.len() > MAX_CREDENTIAL_ID_B64_LEN) {
            return Fido2Response::Error { error: "credential ID too long".into() };
        }

        let challenge = match challenge::create_challenge(
            now,
            challenge::PendingCeremony {
                browser_session_id: session_id,
                ceremony: Ceremony::Authentication,
                user_handle: None,
                user_name: None,
                app: ctx.app_name.clone(),
                extends_user: false,
            },
        ) {
            Ok(c) => c,
            Err(e) => return Fido2Response::Error { error: e },
        };

        let allow_credentials = match credential_id_b64 {
            Some(cid) => vec![AllowCredential {
                cred_type: "public-key".into(),
                id: cid.to_string(),
            }],
            None => Vec::new(),
        };

        Fido2Response::AuthenticateOptions {
            public_key: PublicKeyRequestOptions {
                challenge,
                allow_credentials,
                user_verification: "required".into(),
            },
        }
    }

    /// Handle `authenticate/complete`: verify assertion.
    fn handle_authenticate_complete(
        &self,
        challenge_b64: &str,
        credential_id_b64: &str,
        authenticator_data_b64: &str,
        signature_b64: &str,
        client_data_json_b64: &str,
        _ctx: &RequestContext,
    ) -> Fido2Response {
        let now = match current_time_secs() {
            Ok(t) => t,
            Err(e) => return Fido2Response::Error { error: e },
        };

        // 1. Consume the challenge
        let consumed =
            match challenge::consume_challenge(challenge_b64, now, Ceremony::Authentication) {
                Ok(c) => c,
                Err(e) => return Fido2Response::Error { error: e },
            };

        let session_id = consumed.browser_session_id;
        let app = consumed.app;

        // 2. Parse and verify clientDataJSON
        let (_client_data, client_data_raw) = match webauthn::parse_client_data(
            client_data_json_b64,
            "webauthn.get",
            challenge_b64,
            &self.rp_id,
        ) {
            Ok(cd) => cd,
            Err(e) => return Fido2Response::Error { error: e },
        };

        // 3. Load the stored credential
        let record = match credentials::load_credential(credential_id_b64) {
            Ok(Some(r)) => r,
            Ok(None) => return Fido2Response::Error { error: "unknown credential".into() },
            Err(e) => return Fido2Response::Error { error: e },
        };
        // A credential registered before handles were enclave-issued may
        // carry a handle its registrant chose, possibly someone else's
        // identity. It is never used: it is removed on first sight.
        if !is_runtime_handle(&record.user_handle) {
            let _ = credentials::remove_credential(credential_id_b64, &record.rp_id, &record.user_handle);
            enclave_os_common::enclave_log_info!("fido2: removed one credential whose handle predates enclave-issued handles");
            return Fido2Response::Error { error: "unknown credential".into() };
        }

        // 4. Decode authenticator data
        let auth_data_bytes = match URL_SAFE_NO_PAD.decode(authenticator_data_b64) {
            Ok(b) => b,
            Err(e) => return Fido2Response::Error { error: format!("authenticator_data base64: {e}") },
        };

        let auth_data = match webauthn::parse_authenticator_data(&auth_data_bytes) {
            Ok(ad) => ad,
            Err(e) => return Fido2Response::Error { error: e },
        };

        // 5. Verify flags
        if !auth_data.user_present() {
            return Fido2Response::Error { error: "user not present".into() };
        }
        if !auth_data.user_verified() {
            return Fido2Response::Error { error: "user not verified".into() };
        }

        // 6. Verify rpIdHash
        let expected_rp_hash = webauthn::sha256(self.rp_id.as_bytes());
        if auth_data.rp_id_hash[..] != expected_rp_hash[..] {
            return Fido2Response::Error { error: "rpIdHash mismatch".into() };
        }

        // 7. Verify sign count (strict clone detection per WebAuthn §7.2 step 17)
        //    The spec's condition is that EITHER count being nonzero makes a
        //    non-increasing count a clone signal. Testing only the incoming
        //    count let a response reporting 0 skip the comparison even when
        //    the stored record had already counted -- which is exactly what a
        //    cloned authenticator sends. A permanently-zero counter (the
        //    authenticator does not support one) still passes, because then
        //    both sides are 0.
        if (auth_data.sign_count != 0 || record.sign_count != 0)
            && auth_data.sign_count <= record.sign_count
        {
            return Fido2Response::Error {
                error: format!(
                    "sign count not increasing ({} <= {}) — possible cloned authenticator",
                    auth_data.sign_count, record.sign_count
                ),
            };
        }

        // 8. Verify signature
        //    signed_data = authenticator_data_bytes || SHA-256(clientDataJSON)
        let client_data_hash = webauthn::sha256(&client_data_raw);
        let mut signed_data = auth_data_bytes.clone();
        signed_data.extend_from_slice(&client_data_hash);

        let sig_bytes = match URL_SAFE_NO_PAD.decode(signature_b64) {
            Ok(b) => b,
            Err(e) => return Fido2Response::Error { error: format!("signature base64: {e}") },
        };

        let public_key_bytes = match URL_SAFE_NO_PAD.decode(&record.public_key_raw) {
            Ok(b) => b,
            Err(e) => return Fido2Response::Error { error: format!("stored public key base64: {e}") },
        };

        if let Err(e) = webauthn::verify_signature(&public_key_bytes, &signed_data, &sig_bytes) {
            return Fido2Response::Error { error: e };
        }

        // 9. Update sign count
        if let Err(e) = credentials::update_credential(credential_id_b64, auth_data.sign_count, None) {
            // Log but don't fail — the auth succeeded
            let _ = e;
        }

        // 10. Issue session token for browser
        let session_token = match session_id {
            Some(ref sid) => {
                match sessions::issue_token(now, &record.user_handle, &self.rp_id, credential_id_b64, sid, app) {
                    Ok(token) => Some(token),
                    Err(e) => return Fido2Response::Error { error: e },
                }
            }
            None => None,
        };

        Fido2Response::AuthenticateOk {
            status: "ok".into(),
            session_token,
        }
    }
}

// ---------------------------------------------------------------------------
//  Input checks
// ---------------------------------------------------------------------------

/// A user handle the enclave will register: non-empty, bounded, and free of
/// control characters.
pub fn validate_user_handle(user_handle: &str) -> Result<(), String> {
    if user_handle.is_empty() {
        return Err("user handle must not be empty".into());
    }
    if user_handle.len() > MAX_FIELD_LEN {
        return Err(format!("user handle must be at most {MAX_FIELD_LEN} bytes"));
    }
    if user_handle.chars().any(|c| c.is_control()) {
        return Err("user handle must not contain control characters".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
//  Time helper
// ---------------------------------------------------------------------------

/// Trusted time, Unix seconds. Without it the ceremony is refused: a 0
/// would keep every challenge and session unexpired.
fn current_time_secs() -> Result<u64, String> {
    enclave_os_common::ocall::get_current_time().map_err(|_| "no trusted time".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_handles_are_bounded_and_printable() {
        assert!(validate_user_handle("dXNlci1oYW5kbGU").is_ok());
        assert!(validate_user_handle(&"a".repeat(MAX_FIELD_LEN)).is_ok());
        assert!(validate_user_handle("").is_err());
        assert!(validate_user_handle(&"a".repeat(MAX_FIELD_LEN + 1)).is_err());
        assert!(validate_user_handle("a\nb").is_err());
    }
}
