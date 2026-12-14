// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Wire protocol types for WASM inter-module communication.
//!
//! Clients send [`WasmCall`] requests (serialised as JSON inside
//! [`Request::Data`]) and receive [`WasmResult`] responses.
//!
//! ## Request format
//!
//! ```json
//! {
//!   "wasm_call": {
//!     "app": "my-app",
//!     "function": "process",
//!     "params": [{"type": "string", "value": "hello"}]
//!   }
//! }
//! ```

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::vec::Vec;

/// Serde adapter: encode `Vec<u8>` as a standard-base64 string on the wire.
///
/// Used for `WasmLoad.bytes` so a multi-megabyte cwasm doesn't bloat ~5×
/// when JSON-encoded as an array of integers.
mod base64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};
    use std::vec::Vec;

    pub fn serialize<S: Serializer>(b: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = <&str>::deserialize(d)?;
        STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
//  Envelope — top-level JSON discriminator
// ---------------------------------------------------------------------------

/// Top-level request envelope.
///
/// The `Request::Data` payload is deserialized into this. Unknown fields are
/// refused, so a body meant for another module (a FIDO2 message with a
/// `type`) never parses as a WASM command, and a WASM command can never ride
/// inside such a body (security review 2026-12-01). Exactly one command must
/// be set ([`WasmEnvelope::command_count`]); a body with none is declined so
/// other modules can handle it, and a body with several is refused.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmEnvelope {
    /// Call an exported function on a loaded WASM app.
    #[serde(default)]
    pub wasm_call: Option<WasmCall>,

    /// Load (or replace) a WASM app from raw component bytes.
    #[serde(default)]
    pub wasm_load: Option<WasmLoad>,

    /// Unload a WASM app by name.
    #[serde(default)]
    pub wasm_unload: Option<WasmUnload>,

    /// Delete a WASM app with its data on this enclave: unload it, and remove
    /// its sealed metadata and bytes, every entry of its `app:<name>` and
    /// `rt:<name>` tables and its wrapped-key blobs. Requires the **manager** role.
    #[serde(default)]
    pub wasm_delete: Option<WasmDelete>,

    /// List all loaded WASM apps (no payload needed, just `"wasm_list": {}`).
    #[serde(default)]
    pub wasm_list: Option<WasmList>,

    /// Get the full typed API schema for a WASM app.
    #[serde(default)]
    pub wasm_schema: Option<WasmSchemaRequest>,

    /// Connect-protocol-style function call (named params as JSON object).
    #[serde(default)]
    pub connect_call: Option<ConnectCall>,

    /// Request the MCP tool manifest for a WASM app.
    #[serde(default)]
    pub mcp_tools: Option<WasmMcpRequest>,

    /// Role management for a WASM app.
    ///
    /// Manage user roles in the app's sealed KV space.  Requires app-level
    /// authentication via `app_auth`.  Administrative actions require the
    /// `admin` role.
    #[serde(default)]
    pub app_roles: Option<AppRolesRequest>,

    /// Host-driven billing freeze for a WASM app.
    ///
    /// Set by the management-service when an account's credit balance is
    /// exhausted (and cleared on top-up). Independent of the
    /// configure-then-freeze gate: a config-complete app can still be
    /// billing-frozen. Requires the **manager** role.
    #[serde(default)]
    pub wasm_freeze: Option<WasmFreeze>,

    /// Host-pushed set of funded sponsor relying parties (`x-privasys.price`
    /// payer:"sponsor"). The management-service pushes the rp_ids whose
    /// linked accounts can cover sponsored calls; a sponsored call whose
    /// rp_id is not in the set is refused before dispatch ("relying party
    /// has not funded verification") instead of silently shifting cost to
    /// the owner. Never pushed → no refusal (pre-rollout compatibility).
    /// Requires the **manager** role.
    #[serde(default)]
    pub wasm_funded_rps: Option<WasmFundedRps>,

    /// Rotate a vault-backed app's storage KEK to a new generation.
    ///
    /// A cheap re-wrap, never a re-encrypt: the enclave reconstructs the old KEK
    /// (export) and the new KEK (create, with the supplied grant) from the same
    /// constellation, unwraps the app's `encryption_key` (the KV DEK) under the
    /// old KEK and re-wraps it under the new one, then advances the app's sealed
    /// handle. The sealed KV (encrypted with the unchanged DEK) is never touched.
    /// Requires the **manager** role.
    #[serde(default)]
    pub wasm_rotate_key: Option<WasmRotateKey>,

    /// Set (or clear) an app's attested cross-enclave dependency set, re-minting
    /// its per-app certificate so OID 7.1 reflects the new set on the next
    /// handshake. Runtime-owned; the app cannot issue this. Requires the
    /// **manager** role.
    #[serde(default)]
    pub wasm_set_dependencies: Option<WasmSetDependencies>,
}

impl WasmEnvelope {
    /// How many commands the envelope carries; a valid request carries one.
    pub fn command_count(&self) -> usize {
        [
            self.wasm_call.is_some(),
            self.wasm_load.is_some(),
            self.wasm_unload.is_some(),
            self.wasm_delete.is_some(),
            self.wasm_list.is_some(),
            self.wasm_schema.is_some(),
            self.connect_call.is_some(),
            self.mcp_tools.is_some(),
            self.app_roles.is_some(),
            self.wasm_freeze.is_some(),
            self.wasm_funded_rps.is_some(),
            self.wasm_rotate_key.is_some(),
            self.wasm_set_dependencies.is_some(),
        ]
        .iter()
        .filter(|set| **set)
        .count()
    }
}

/// Set an app's attested cross-enclave dependency set.
///
/// ```json
/// { "wasm_set_dependencies": { "name": "my-app", "dependencies": "<base64 canonical>" } }
/// ```
///
/// `dependencies` is the canonical OID 7.1 encoding (standard base64). The
/// runtime validates it (decode + re-encode canonical), seals it, and re-mints
/// the per-app leaf. Absent/empty clears the set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmSetDependencies {
    /// App identifier whose dependency set is being set.
    pub name: String,
    /// Canonical dependency-set encoding, standard base64. Absent/empty clears it.
    #[serde(default)]
    pub dependencies: Option<String>,
}

/// Rotate a vault-backed app's storage KEK to a new key generation.
///
/// ```json
/// {
///   "wasm_rotate_key": {
///     "name": "my-app",
///     "new_handle": "apps.privasys.org/<app-id>/storage-kek/v2",
///     "new_key_creation_grant": "<jwt>",
///     "mgmt_url": "https://manage.privasys.org",
///     "environment": "prod"
///   }
/// }
/// ```
///
/// The old handle is the app's currently sealed generation; only the new handle
/// and its owner-minted grant come in here. Without the `new_vault_*` fields
/// both KEKs are reconstructed from the same constellation the app is already
/// sealed to (a generation rotation). With them, the new KEK is created on the
/// TARGET constellation instead — the graceful cross-constellation migration,
/// mirroring the container rotate request — and the app's sealed constellation
/// selection advances to it. With `"renew": true` the new handle holds the
/// same KEK as the current one (a renewal, before the 90-day vault expiry).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmRotateKey {
    /// App identifier to rotate.
    pub name: String,
    /// The new-generation key handle (typically `…/storage-kek/v<N+1>`).
    pub new_handle: String,
    /// Owner-minted key-creation grant (JWT) authorising creation of the new
    /// generation on the constellation.
    pub new_key_creation_grant: String,
    /// Management-service base URL for the vault directory, used only if the app
    /// has no sealed selection to reuse.
    #[serde(default)]
    pub mgmt_url: Option<String>,
    /// Platform environment for the directory query (`dev` / `prod`).
    #[serde(default)]
    pub environment: Option<String>,
    /// TARGET constellation endpoints (`"host:port"` each) for a
    /// cross-constellation migration. Addressing, not trust: the vaults must
    /// still pass RA-TLS against `new_vault_mrenclave` and the key policy
    /// remains the boundary.
    #[serde(default)]
    pub new_vault_endpoints: Option<Vec<String>>,
    /// TARGET constellation vault MRENCLAVE (64 hex chars).
    #[serde(default)]
    pub new_vault_mrenclave: Option<String>,
    /// TARGET constellation attestation server (verify endpoint URL).
    #[serde(default)]
    pub new_vault_attestation_server: Option<String>,
    /// TARGET constellation CA trust anchors, hex-encoded DER each.
    #[serde(default)]
    pub new_vault_ca_roots: Option<Vec<String>>,
    /// TARGET constellation Shamir threshold (defaults to 2).
    #[serde(default)]
    pub new_vault_threshold: Option<usize>,
    /// TARGET constellation OIDC issuer (informational, carried in the sealed
    /// selection for a later re-author).
    #[serde(default)]
    pub new_vault_oidc_issuer: Option<String>,
    /// SOURCE constellation OIDC issuer and audience, for a renewal or
    /// rotation that carries the key's policy from a vault built before step 1
    /// (it has no identity call): the enclave derives the source's interim
    /// billing id from them (formats §1, §9). Ignored when the source vaults
    /// answer `GetVaultIdentity`.
    #[serde(default)]
    pub source_vault_oidc_issuer: Option<String>,
    #[serde(default)]
    pub source_vault_oidc_audience: Option<String>,
    /// TARGET constellation acceptable Intel TCB statuses (empty/absent =
    /// no TCB acceptance check on the dial).
    #[serde(default)]
    pub new_vault_acceptable_tcb_statuses: Option<Vec<String>>,
    /// `true` RENEWS instead of rotating: `new_handle` is created with the
    /// SAME KEK the current handle holds (a vault key expires 90 days after
    /// creation and cannot be extended), so the direct-TLS branch and the ACME
    /// account stay put, and the current handle's wrapped blob is kept. The
    /// enclave refuses to switch when `new_handle` turns out to hold another
    /// KEK. Absent or `false` is the rotation above, with a fresh KEK.
    #[serde(default)]
    pub renew: bool,
    /// Members (`"host:port"`) of the app's CURRENT vault group that are gone
    /// for good (`source_gone`): the key then moves on the members left
    /// (`vaultkey::plan_gone_move`). Only with `renew` and a target group;
    /// the control plane sends it only for an administrator's renewal naming
    /// members marked lost. Absent or empty: every member is read as before.
    #[serde(default)]
    pub source_gone: Option<Vec<String>>,
    /// With `renew`: ask the target vaults to take the new grant's (narrower)
    /// policy instead of carrying the current one verbatim. Every target vault
    /// must publish `carry-narrow-v1`, and the new policy must still let this
    /// app read its key; the vaults refuse anything wider than the current one.
    #[serde(default)]
    pub narrow: bool,
}

/// Host-driven billing freeze command.
///
/// ```json
/// { "wasm_freeze": { "name": "my-app", "frozen": true, "reason": "credits_exhausted" } }
/// ```
///
/// `frozen: true` pauses every billable export of the app, returning a clear
/// runtime error carrying `reason`. `frozen: false` lifts the billing freeze.
/// Attestation continues to be served while frozen so the chain stays
/// verifiable. The state is in-memory only; after an enclave restart the
/// management-service re-evaluates the balance and re-applies the freeze.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmFreeze {
    /// App identifier to freeze or unfreeze.
    pub name: String,
    /// `true` to freeze, `false` to unfreeze.
    pub frozen: bool,
    /// Machine-readable freeze reason (e.g. `credits_exhausted`,
    /// `admin_hold`). Ignored when `frozen` is `false`.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Host-pushed funded-sponsor set (see `WasmEnvelope::wasm_funded_rps`).
///
/// Replaces the previous set wholesale on every push (the host re-asserts
/// it each sweep, like the billing freeze).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmFundedRps {
    /// rp_ids whose sponsor accounts are funded. Enclave-global (funding is
    /// account-level, not per-app).
    #[serde(default)]
    pub rp_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
//  Management commands — load / unload / list
// ---------------------------------------------------------------------------

/// Load a WASM component into the enclave at runtime.
///
/// ```json
/// {
///   "wasm_load": {
///     "name": "my-app",
///     "bytes": [0, 97, 115, 109, ...]
///   }
/// }
/// ```
///
/// The `bytes` field contains the raw WASM component bytecode.
/// If an app with the same name is already loaded, it will be replaced.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmLoad {
    /// App identifier — used in subsequent `wasm_call` requests.
    pub name: String,
    /// Raw WASM component bytecode (AOT-compiled), wire-encoded as
    /// standard base64.
    #[serde(with = "base64_bytes")]
    pub bytes: Vec<u8>,
    /// SNI hostname for this app's dedicated TLS certificate.
    ///
    /// If absent, defaults to the app `name`. Clients connecting via
    /// this hostname will receive a per-app X.509 certificate containing
    /// the app's config Merkle root and any declared OID extensions.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Bring-Your-Own-Key: hex-encoded 32-byte AES-256 encryption key
    /// for this app's KV store data.
    ///
    /// If absent, a random key is generated inside the enclave via
    /// RDRAND. The generated key exists only in enclave memory and is
    /// destroyed when the app is unloaded — making any on-disk data
    /// permanently unrecoverable.
    ///
    /// If present, the caller supplies the key so the same data can be
    /// read across app reloads.
    #[serde(default)]
    pub encryption_key: Option<String>,
    /// Replay-mode cluster transactions: replicas RE-EXECUTE this
    /// app's transactions deterministically and verify the write-set
    /// instead of trusting it. Loading enforces the transaction
    /// world: imports of https egress or raw sockets are rejected
    /// (wasi:random stays available, backed by the per-transaction
    /// DRBG; clocks are frozen to the committed timestamp). The app
    /// must be loaded IDENTICALLY on every cluster node.
    #[serde(default)]
    pub txn_replay: bool,
    /// Optional per-app permission policy.
    ///
    /// When present, the enclave enforces per-function access control on
    /// `wasm_call` requests using the app developer's own OIDC provider.
    /// The SHA-256 hash of the serialised permissions JSON is embedded in
    /// the per-app RA-TLS certificate as OID `1.3.6.1.4.1.65230.5.2`.
    ///
    /// When absent, all exported functions are callable without
    /// authentication.
    #[serde(default)]
    pub permissions: Option<AppPermissions>,
    /// Maximum fuel budget per call for this app.
    ///
    /// Each `wasm_call` invocation starts with this many fuel units.
    /// When the budget is exhausted, the WASM instance traps.
    /// Defaults to `DEFAULT_MAX_FUEL` (1 000 000 000, about a second or two of
    /// compute) when absent.
    #[serde(default)]
    pub max_fuel: Option<u64>,
    /// Whether to expose this app as an MCP tool server.
    ///
    /// When `true` (the default), the schema endpoint includes an
    /// MCP-compatible tool manifest derived from the app's WIT types
    /// and `///` doc comments embedded in the `package-docs` custom
    /// section of the `.wasm` binary.
    ///
    /// Set to `false` to disable MCP tool generation for this app.
    #[serde(default = "default_mcp_enabled")]
    pub mcp_enabled: Option<bool>,
    /// Optional pre-extracted WIT doc comments and auth annotations.
    ///
    /// AOT compilation strips WASM custom sections from the `.cwasm`
    /// binary, so the `package-docs` section injected at build time is
    /// lost.  This field allows the management service to pass the docs
    /// as a separate JSON map so the enclave can still attach `///`
    /// descriptions to the MCP tool manifest.
    ///
    /// Also carries `@auth` annotations extracted from WIT comments:
    ///   `"auth:func-name"` → per-function auth policy
    ///   `"auth:__default__"` → world-level default auth policy
    ///
    /// Keys use the same flat format as `inject-wit-docs.py`:
    ///   `"func-name"` → function description
    ///   `"func-name.param"` → parameter description
    #[serde(default)]
    pub docs: Option<std::collections::BTreeMap<String, String>>,

    /// Optional config-API decoration. When present, the wasm runtime
    /// freezes all non-configure paths with HTTP 503 until the
    /// declared endpoint has been called successfully. The flag is
    /// in-process only; after a restart the app is frozen again.
    ///
    /// Sourced from a WIT decoration on the app (the wasm equivalent
    /// of a Dockerfile `LABEL org.privasys.config_api`); these win
    /// because they are part of the measurement. `privasys.json` may
    /// be used as a fallback.
    #[serde(default)]
    pub config_api: Option<ConfigApi>,

    /// Per-app owners team. List of platform OIDC `sub` claims that
    /// are authorised to call WIT exports decorated `@auth owner`
    /// (typically the `@config-api` entrypoint). The list is supplied
    /// by the management service and persisted with the app metadata,
    /// so that owner-only calls succeed across enclave restarts
    /// without consulting the platform.
    ///
    /// When empty, no caller can satisfy the Owner policy and the
    /// `@config-api` export remains inaccessible — this is intentional
    /// belt-and-braces for misconfigured deployments.
    #[serde(default)]
    pub owners: Vec<String>,

    /// Platform-assigned app identity (apps.id, a UUID string). When present,
    /// the enclave stamps it (raw 16 bytes) at OID 4.1 on the per-app leaf so a
    /// vault key can be sealed to THIS app (MR_APP) and a same-cwasm peer with a
    /// different app-id cannot unseal it. Absent keeps the MR_ENCLAVE behaviour.
    /// See the MR_APP / promote-step-up design.
    #[serde(default)]
    pub app_id: Option<String>,

    /// Vault-backed key opt-in (Part 2). When true, the app's KV `encryption_key`
    /// is envelope-wrapped under a KEK the **enclave itself** provisions from the
    /// Enclave Vault constellation, so the data survives an enclave upgrade. The
    /// platform supplies this flag, the directory location (`mgmt_url`), and a
    /// key-creation grant — never the vaults or any secret. The enclave discovers
    /// the constellation via the directory, derives the handle from `app_id`, and
    /// on first boot creates the key with the grant (the owner-bound policy is
    /// authored platform-side and carried in the grant); it seals the resulting
    /// selection in `AppMeta`.
    #[serde(default)]
    pub vault_backed: bool,
    /// Management-service base URL the enclave queries for the vault directory
    /// (`GET /api/v1/vaults`, authenticated by a timestamp-bound quote). Only
    /// meaningful when `vault_backed` is true.
    #[serde(default)]
    pub mgmt_url: Option<String>,
    /// Platform environment for the directory query (`dev` / `prod`). Defaults to
    /// `prod` when absent. Only meaningful when `vault_backed` is true.
    #[serde(default)]
    pub environment: Option<String>,
    /// Key-creation grant (JWT) the enclave presents to create the key on first
    /// boot. Only meaningful when `vault_backed` is true; unused once the key
    /// exists.
    #[serde(default)]
    pub key_creation_grant: Option<String>,
    /// Vault key handle (the current generation), supplied by the platform.
    ///
    /// The platform is the courier of the handle, not the trust root: the
    /// owner-minted grant is what authorises it, and the vault enforces that the
    /// handle falls under this app's scope (`apps.privasys.org/<app-id>`) against
    /// the attested app-id on the RA-TLS leaf. When absent, the enclave falls
    /// back to deriving `apps.privasys.org/<app-id>/storage-kek/v1` (the v1
    /// generation), preserving the pre-rotation behaviour. After a key rotation
    /// the platform supplies the advanced generation (`…/v<N>`) here so an
    /// upgrade re-wrap unwraps the DEK under the live KEK. Only meaningful when
    /// `vault_backed` is true.
    #[serde(default)]
    pub key_handle: Option<String>,
    /// Attested cross-enclave dependency set, as the canonical OID 7.1 encoding in
    /// standard base64. Runtime-owned (the app cannot set it). Validated and
    /// re-canonicalised by the enclave, sealed, and stamped on the per-app leaf.
    /// Absent means the app declares no dependencies.
    #[serde(default)]
    pub dependencies: Option<String>,
}

/// Configure-endpoint declaration. See [`WasmLoad::config_api`].
///
/// WASM apps are dispatched by exported function name, not by HTTP path,
/// so the configure decoration is a single function name (e.g. `"configure"`).
/// Until the named function returns Ok and the app calls
/// `set-config-complete`, all other `wasm_call` invocations on the app
/// fail with `"app is awaiting initial configuration"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigApi {
    /// Exported function name (matches the export key used by `wasm_call`).
    pub function: String,
}

/// Unload a WASM app by name.
///
/// ```json
/// { "wasm_unload": { "name": "my-app" } }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmUnload {
    /// App identifier to remove.
    pub name: String,
}

/// Delete a WASM app with its data.
///
/// ```json
/// { "wasm_delete": { "name": "my-app", "app_id": "<32 lower-case hex>" } }
/// ```
///
/// `app_id` is the platform's app id. When this enclave holds the app, its
/// sealed metadata must name the same id, or nothing is deleted. The wrapped
/// key blobs deleted are those under `apps.privasys.org/<app_id>/`, never a
/// handle the request names. An app this enclave does not know answers
/// `deleted` once its leftovers are gone, so a retry is safe.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmDelete {
    /// App name.
    pub name: String,
    /// Platform app id, 32 lower-case hex digits.
    pub app_id: String,
}

/// List all loaded WASM apps.
///
/// ```json
/// { "wasm_list": {} }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmList {}

/// Request the typed API schema for a WASM app.
///
/// ```json
/// { "wasm_schema": { "app": "my-app" } }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmSchemaRequest {
    /// App identifier.
    pub app: String,
    /// App-level OIDC bearer token (same semantics as [`WasmCall::app_auth`]).
    ///
    /// Required when the app has a `permissions` policy with a non-public
    /// `schema_policy`.
    #[serde(default)]
    pub app_auth: Option<String>,
}

/// Connect-protocol-style function call.
///
/// Instead of positional [`WasmParam`] values, the caller sends a JSON
/// object with named fields.  The enclave uses the function's WIT schema
/// to convert names to positional parameters.
///
/// ```json
/// { "connect_call": { "app": "my-app", "function": "get", "body": {"key": "hello"} } }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectCall {
    /// App identifier.
    pub app: String,
    /// Function name (or qualified `interface/function`).
    pub function: String,
    /// Named parameters as a JSON object.
    #[serde(default)]
    pub body: serde_json::Value,
    /// App-level OIDC bearer token (same semantics as [`WasmCall::app_auth`]).
    #[serde(default)]
    pub app_auth: Option<String>,
    /// Caller's billing pre-approval (the literal `X-Billing-Approved` header
    /// value, e.g. `"5000 credits"`). Same semantics as
    /// [`WasmCall::billing_approved`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_approved: Option<String>,
}

/// Request the MCP tool manifest for a WASM app.
///
/// ```json
/// { "mcp_tools": { "app": "my-app" } }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmMcpRequest {
    /// App identifier.
    pub app: String,
    /// App-level OIDC bearer token (same semantics as [`WasmCall::app_auth`]).
    #[serde(default)]
    pub app_auth: Option<String>,
}

// ---------------------------------------------------------------------------
//  MCP tool manifest types
// ---------------------------------------------------------------------------

/// MCP-compatible tool manifest for a WASM app.
///
/// Each exported function becomes an MCP tool whose `inputSchema` is a
/// JSON Schema object derived from the function's WIT parameter types.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolManifest {
    /// App identifier.
    pub name: String,
    /// List of tools (one per exported function).
    pub tools: Vec<McpTool>,
}

/// A single MCP tool derived from a WIT exported function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTool {
    /// Tool name (function path, e.g. `"hello"` or `"my-api/transform"`).
    pub name: String,
    /// Human-readable description from `///` doc comments in WIT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// JSON Schema for the tool's input parameters.
    #[serde(rename = "inputSchema")]
    pub input_schema: serde_json::Value,
}

/// Result of a management operation (load / unload / list).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum WasmManagementResult {
    /// App loaded successfully.
    #[serde(rename = "loaded")]
    Loaded {
        /// The loaded app's metadata.
        app: AppInfo,
    },
    /// App unloaded successfully.
    #[serde(rename = "unloaded")]
    Unloaded {
        /// Name of the removed app.
        name: String,
    },
    /// App deleted with its data (`wasm_delete`): nothing of it is left on
    /// this enclave's host. The counts are what this call removed.
    #[serde(rename = "deleted")]
    Deleted {
        /// Name of the deleted app.
        name: String,
        /// Entries removed from its `app:<name>` and `rt:<name>` tables.
        table_entries: u64,
        /// Wrapped-key blobs removed.
        key_blobs: u64,
    },
    /// App not found (unload of non-existent app).
    #[serde(rename = "not_found")]
    NotFound {
        /// Name that was requested.
        name: String,
    },
    /// List of all loaded apps.
    #[serde(rename = "apps")]
    Apps {
        /// All currently loaded apps with metadata.
        apps: Vec<AppInfo>,
    },
    /// Management operation failed.
    #[serde(rename = "error")]
    Error {
        /// Human-readable error message.
        message: String,
    },
    /// App schema response.
    #[serde(rename = "schema")]
    Schema {
        /// Full typed API schema.
        schema: AppSchema,
    },
    /// MCP tool manifest response.
    #[serde(rename = "mcp_tools")]
    McpTools {
        /// MCP-compatible tool manifest.
        manifest: McpToolManifest,
    },
    /// Role management response.
    #[serde(rename = "roles")]
    Roles {
        /// Role management result.
        result: AppRolesResult,
    },
    /// Host-driven billing freeze state changed.
    #[serde(rename = "frozen")]
    Frozen {
        /// App the freeze state was applied to.
        name: String,
        /// The freeze state now in effect.
        frozen: bool,
        /// The reason recorded when freezing (echoed back; `None` when
        /// unfreezing).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// The host-pushed funded-sponsor set was replaced.
    #[serde(rename = "funded_rps_set")]
    FundedRpsSet {
        /// Number of rp_ids now in the set.
        count: usize,
    },
    /// A vault-backed app's storage KEK was rotated to a new generation.
    #[serde(rename = "rotated")]
    Rotated {
        /// App whose key was rotated.
        name: String,
        /// The new-generation handle now in effect.
        handle: String,
        /// The vaults took the grant's narrower policy (a `narrow` renewal on
        /// a group where every member accepts it). False when the renewal fell
        /// back to carrying the policy unchanged.
        #[serde(default)]
        narrowed: bool,
        /// Whether a person may export the new generation (OID 6.2); absent
        /// when it could not be read.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_exportable: Option<bool>,
    },
    /// An app's attested cross-enclave dependency set was updated.
    #[serde(rename = "dependencies_set")]
    DependenciesSet {
        /// App whose dependency set was updated.
        name: String,
        /// `true` when a set was applied, `false` when it was cleared.
        present: bool,
    },
}

// ---------------------------------------------------------------------------
//  WasmCall — incoming request
// ---------------------------------------------------------------------------

/// A call targeting a specific WASM app and exported function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmCall {
    /// Registered app identifier (the name used when the app was loaded).
    pub app: String,
    /// Exported function name to invoke.
    pub function: String,
    /// Positional parameters, each with a type tag and value.
    ///
    /// An empty vec means no parameters.
    #[serde(default)]
    pub params: Vec<WasmParam>,
    /// App-level authentication token (OIDC JWT or FIDO2 session token).
    ///
    /// When the app has a `permissions` policy, this token is verified
    /// against the app developer's OIDC provider (JWT) or the enclave's
    /// FIDO2 session store (opaque hex token).  The field is separate
    /// from the top-level `"auth"` to avoid collision with the platform
    /// auth layer.
    #[serde(default)]
    pub app_auth: Option<String>,
    /// Caller's billing pre-approval — the LITERAL `X-Billing-Approved`
    /// header value forwarded by the platform (e.g. `"5000 credits"`).
    ///
    /// For a caller-priced function (`x-privasys.price`, payer `caller`,
    /// no applicable exemption) this MUST parse as exactly the attested
    /// price (`"<credits> credits"`); a missing or mismatched approval is
    /// refused before dispatch. Because the measured runtime performs the
    /// comparison against the measured price, a successful call is
    /// attestable proof the caller pre-approved exactly the price charged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_approved: Option<String>,
}

/// A typed parameter passed to a WASM function.
///
/// This mirrors the Component Model value types that can cross the
/// host↔guest boundary.  We keep this simple: the JSON carries a type
/// tag so the host can construct the correct `wasmtime::component::Val`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum WasmParam {
    /// A boolean value.
    #[serde(rename = "bool")]
    Bool(bool),
    /// A signed 32-bit integer.
    #[serde(rename = "s32")]
    S32(i32),
    /// A signed 64-bit integer.
    #[serde(rename = "s64")]
    S64(i64),
    /// An unsigned 32-bit integer.
    #[serde(rename = "u32")]
    U32(u32),
    /// An unsigned 64-bit integer.
    #[serde(rename = "u64")]
    U64(u64),
    /// A 32-bit float.
    #[serde(rename = "f32")]
    F32(f32),
    /// A 64-bit float.
    #[serde(rename = "f64")]
    F64(f64),
    /// A UTF-8 string.
    #[serde(rename = "string")]
    String(String),
    /// Raw bytes (base64-encoded in JSON).
    #[serde(rename = "bytes")]
    Bytes(Vec<u8>),
    /// A list of typed values.
    #[serde(rename = "list")]
    List(Vec<WasmParam>),
    /// A record with named fields.
    #[serde(rename = "record")]
    Record(Vec<(String, WasmParam)>),
    /// An enum case (identified by name).
    #[serde(rename = "enum")]
    Enum(String),
    /// An optional value (Some or None).
    #[serde(rename = "option")]
    Option(Option<Box<WasmParam>>),
    /// A variant case with optional payload.
    #[serde(rename = "variant")]
    Variant(String, Option<Box<WasmParam>>),
    /// A tuple of positional values.
    #[serde(rename = "tuple")]
    Tuple(Vec<WasmParam>),
    /// A set of named flags.
    #[serde(rename = "flags")]
    Flags(Vec<String>),
}

// ---------------------------------------------------------------------------
//  WasmResult — outgoing response
// ---------------------------------------------------------------------------

/// Result of a WASM function call.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum WasmResult {
    /// Successful execution with return values.
    #[serde(rename = "ok")]
    Ok {
        /// Return values from the function (may be empty for void fns).
        #[serde(default)]
        returns: Vec<WasmValue>,
        /// Credits actually charged for this call (`x-privasys.price`).
        /// Absent = free / exempt. The platform surfaces it to the caller
        /// as the `X-Billing-Charged` response header.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        billing_charged: Option<u64>,
    },
    /// Execution failed.
    #[serde(rename = "error")]
    Error {
        /// Human-readable error message.
        message: String,
    },
}

/// A value returned from a WASM function call.
///
/// Mirrors [`WasmParam`] but is output-only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum WasmValue {
    #[serde(rename = "bool")]
    Bool(bool),
    #[serde(rename = "s32")]
    S32(i32),
    #[serde(rename = "s64")]
    S64(i64),
    #[serde(rename = "u32")]
    U32(u32),
    #[serde(rename = "u64")]
    U64(u64),
    #[serde(rename = "f32")]
    F32(f32),
    #[serde(rename = "f64")]
    F64(f64),
    #[serde(rename = "string")]
    String(String),
    #[serde(rename = "bytes")]
    Bytes(Vec<u8>),
    /// Record value — fields rendered as a JSON object whose keys are the
    /// WIT field names. Used for record/tuple/option/variant/enum/flags
    /// returns so callers can read individual fields directly.
    #[serde(rename = "record")]
    Record(serde_json::Value),
    /// List value — rendered as a JSON array.
    #[serde(rename = "list")]
    List(serde_json::Value),
}

// ---------------------------------------------------------------------------
//  App metadata (returned by list-apps)
// ---------------------------------------------------------------------------

/// Metadata for a loaded WASM app, suitable for inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppInfo {
    /// App identifier.
    pub name: String,
    /// SNI hostname for this app's dedicated TLS certificate.
    pub hostname: String,
    /// SHA-256 of the WASM component bytecode (hex-encoded).
    pub code_hash: String,
    /// How the app's KV store encryption key was provisioned.
    ///
    /// - `"byok:<fingerprint>"`: Bring-Your-Own-Key — caller supplied the
    ///   key; `<fingerprint>` is the hex SHA-256 of the raw key bytes.
    /// - `"generated"`: Key was generated inside the enclave via RDRAND.
    pub key_source: String,
    /// Exported function signatures discovered from the component.
    pub exports: Vec<ExportedFunc>,
    /// SHA-256 hash of the app configuration (hex), or `null` if no
    /// permissions policy is configured (all functions are public).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration_hash: Option<String>,
    /// Maximum fuel budget per call for this app.
    pub max_fuel: u64,
    /// Whether the app is currently compiled in enclave memory.
    ///
    /// Unloaded apps are still persisted in the sealed KV store and
    /// will be recompiled on the next `wasm_call`.
    pub loaded: bool,
}

/// An exported function signature discovered from a WASM component.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedFunc {
    /// Function name.
    pub name: String,
    /// Number of parameters.
    pub param_count: usize,
    /// Number of return values.
    pub result_count: usize,
}

// ---------------------------------------------------------------------------
//  Per-app permission policy
// ---------------------------------------------------------------------------

/// Per-app permission policy supplied by the app developer.
///
/// Allows the app developer to bring their own OIDC provider and define
/// per-function access control.  The enclave enforces these rules at
/// `wasm_call` time.
///
/// The SHA-256 hash of the canonical JSON serialisation is included in
/// the per-app RA-TLS certificate (OID `1.3.6.1.4.1.65230.5.2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPermissions {
    /// Schema version (must be `1`).
    pub version: u32,
    /// App developer's OIDC provider configuration for token verification.
    ///
    /// Optional when `fido2` is `true` — apps may use FIDO2-only auth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<AppOidcConfig>,
    /// Accept FIDO2 session tokens from the enclave's FIDO2 module.
    ///
    /// When `true`, callers may pass a FIDO2 session token (opaque hex
    /// string) in `app_auth` instead of an OIDC JWT.  The token is
    /// validated against the enclave's in-memory session store.
    ///
    /// FIDO2 tokens satisfy `Authenticated` policy. They carry the roles held
    /// for the user in the app's sealed role store (built with `app-auth`),
    /// which never include `admin`: admin comes only from an OIDC JWT.
    #[serde(default)]
    pub fido2: bool,
    /// Default policy for functions not listed in `functions`.
    ///
    /// - `"public"` — no authentication required
    /// - `"authenticated"` — valid token required (OIDC JWT or FIDO2 session)
    /// - `"role"` — requires `default_roles` (OIDC roles, or FIDO2 roles from
    ///   the app's role store; `admin` only ever from OIDC)
    #[serde(default = "default_policy")]
    pub default_policy: FunctionPolicy,
    /// Roles required when `default_policy` is `Role`.
    #[serde(default)]
    pub default_roles: Vec<String>,
    /// Per-function policy overrides.  Key is the exported function name
    /// (e.g. `"process"` or `"my-api/transform"`).
    #[serde(default)]
    pub functions: BTreeMap<String, FunctionPermission>,
    /// Access policy for the schema endpoint (`wasm_schema` / `GET /rpc/<app>/schema`).
    ///
    /// Defaults to `public` — anyone can view the schema.  Set to
    /// `authenticated` or `role` to restrict schema discovery.
    #[serde(default = "default_policy")]
    pub schema_policy: FunctionPolicy,
    /// Roles required when `schema_policy` is `Role`.
    #[serde(default)]
    pub schema_roles: Vec<String>,
    /// Default API fee for functions without a per-function `price`
    /// (from `price:__default__`). `None` = free by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_price: Option<PriceRule>,
    /// Hosts the app may open outbound connections to, from the WIT
    /// `@egress` annotation; see `enclave_os_common::egress_policy`. `None`:
    /// anywhere. `Some(empty)`: nowhere. Being part of the permissions, it is
    /// folded into the configuration hash (OID 5.2); skipped when `None` so
    /// apps that declare nothing keep their existing hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<Vec<String>>,
}

impl AppPermissions {
    /// Resolve the effective price rule for a function: the per-function
    /// rule, else the app default; `None` when the result would be free
    /// (absent or zero credits).
    pub fn price_for(&self, func: &str) -> Option<&PriceRule> {
        self.functions
            .get(func)
            .and_then(|f| f.price.as_ref())
            .or(self.default_price.as_ref())
            .filter(|p| p.credits > 0)
    }
}

/// OIDC provider configuration for an app's own identity provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppOidcConfig {
    /// OIDC issuer URL (e.g. `https://auth.app-owner.com`).
    pub issuer: String,
    /// JWKS endpoint for token signature verification.
    pub jwks_uri: String,
    /// Expected `aud` claim in app user tokens.
    pub audience: String,
    /// Claim path for roles (default: `"roles"`).
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
}

/// Access policy for a single exported function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionPermission {
    /// The policy type.
    pub policy: FunctionPolicy,
    /// Roles required when `policy` is `Role`.  Caller must have at
    /// least one of these roles.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Developer-set per-call API fee (`x-privasys.price`). `None` = free.
    /// Optional and skipped when absent so existing apps' canonical
    /// permissions JSON — and thus their configuration hash — is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price: Option<PriceRule>,
}

/// Payer mode for a priced function (`x-privasys.price`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Payer {
    /// The authenticated caller is debited (default).
    #[default]
    Caller,
    /// A third party named in the request pays; the caller pays nothing.
    Sponsor,
}

/// Developer-set per-call API fee for one exported function.
///
/// Parsed from `price:<func>` docs entries (the WIT `@price` annotation,
/// mirroring `@auth`) and folded into [`AppPermissions`], so it is part of
/// the measured configuration hash: the fee a payer is charged is exactly
/// the attested, advertised price. On each successful (non-`Err`) call the
/// runtime records an `api_fee` event which the management-service pulls
/// and settles (payer debited, owner 85%, platform 15%).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriceRule {
    /// Fee in credits charged to the payer per successful call.
    /// `0` = free (today's behaviour).
    #[serde(default)]
    pub credits: u64,
    /// Who pays: the authenticated caller (default) or a request-named sponsor.
    #[serde(default)]
    pub payer: Payer,
    /// Request parameter naming the sponsor id (required iff `payer` is
    /// `sponsor`); resolved to a funded account platform-side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor_from: Option<String>,
    /// Caller classes exempt from the fee (caller mode only). v1 class:
    /// `"wallet"` — the caller's token carries the IdP's non-identifying
    /// wallet marker.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub free_for: Vec<String>,
}

/// Access policy type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FunctionPolicy {
    /// No authentication required — anyone can call.
    Public,
    /// A valid OIDC token is required but no specific role.
    Authenticated,
    /// A valid OIDC token with at least one of the specified roles.
    Role,
    /// Restricted to the app's owners team: the caller's `app_auth`
    /// bearer must yield a `sub` on the per-app owners list shipped in
    /// `wasm_load.owners` (NOT the platform `manager` role — managers
    /// can deploy any app, but an app's private functions belong to its
    /// team). Note the `@config-api` function is gated independently of
    /// this annotation (the configure-authz standard): it always
    /// requires the per-app config role
    /// `<audience>:app:<app-id-hex>:owner|admin` on a platform bearer,
    /// with owners-team membership as the transitional fallback.
    Owner,
}

fn default_policy() -> FunctionPolicy {
    FunctionPolicy::Public
}

fn default_roles_claim() -> String {
    "roles".into()
}

fn default_mcp_enabled() -> Option<bool> {
    Some(true)
}

// ---------------------------------------------------------------------------
//  Per-app role management
// ---------------------------------------------------------------------------

/// Role management request for a WASM app.
///
/// Manages user roles in the app's sealed KV space.  The calling user
/// must authenticate via `app_auth` (FIDO2 session token or OIDC JWT).
/// Administrative actions require the `admin` role.
///
/// ```json
/// { "app_roles": { "app": "my-app", "app_auth": "...", "action": "list_users" } }
/// { "app_roles": { "app": "my-app", "app_auth": "...", "action": "set_roles",
///                   "data": {"user_handle": "abc", "roles": ["admin"]} } }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRolesRequest {
    /// App identifier.
    pub app: String,
    /// App-level authentication token.
    #[serde(default)]
    pub app_auth: Option<String>,
    /// The role management action and its parameters.
    #[serde(flatten)]
    pub action: AppRolesAction,
}

/// Role management action.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", content = "data")]
pub enum AppRolesAction {
    /// Get roles for a specific user (admin required).
    #[serde(rename = "get_roles")]
    GetRoles { user_handle: String },
    /// Assign roles to a user (admin required).
    #[serde(rename = "set_roles")]
    SetRoles {
        user_handle: String,
        roles: Vec<String>,
    },
    /// Remove all roles from a user (admin required).
    #[serde(rename = "remove_roles")]
    RemoveRoles { user_handle: String },
    /// List all users and their roles (admin required).
    #[serde(rename = "list_users")]
    ListUsers,
    /// Get the default roles for new users (admin required).
    #[serde(rename = "get_default_roles")]
    GetDefaultRoles,
    /// Set the default roles for new users (admin required).
    #[serde(rename = "set_default_roles")]
    SetDefaultRoles { roles: Vec<String> },
    /// Get the calling user's own roles (any authenticated user).
    #[serde(rename = "my_roles")]
    MyRoles,
}

/// Result of a role management operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum AppRolesResult {
    /// A single user's roles.
    #[serde(rename = "roles")]
    Roles {
        user_handle: String,
        roles: Vec<String>,
    },
    /// All users and their roles.
    #[serde(rename = "users")]
    Users { users: Vec<UserRoles> },
    /// Default roles configuration.
    #[serde(rename = "default_roles")]
    DefaultRoles { roles: Vec<String> },
    /// Action completed successfully.
    #[serde(rename = "ok")]
    Ok { message: String },
}

/// A user and their assigned roles.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRoles {
    pub user_handle: String,
    pub roles: Vec<String>,
}

// ---------------------------------------------------------------------------
//  WIT type descriptors & API schema
// ---------------------------------------------------------------------------

/// Serialisable WIT type descriptor.
///
/// Represents the full WIT type system: scalars, strings, lists, records,
/// variants, options, results, tuples, enums, and flags.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum WitType {
    Bool,
    U8,
    U16,
    U32,
    U64,
    S8,
    S16,
    S32,
    S64,
    #[serde(rename = "f32")]
    Float32,
    #[serde(rename = "f64")]
    Float64,
    Char,
    String,
    List {
        element: Box<WitType>,
    },
    Option {
        inner: Box<WitType>,
    },
    Result {
        #[serde(skip_serializing_if = "Option::is_none")]
        ok: Option<Box<WitType>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        err: Option<Box<WitType>>,
    },
    Record {
        fields: Vec<FieldSchema>,
    },
    Variant {
        cases: Vec<CaseSchema>,
    },
    Tuple {
        elements: Vec<WitType>,
    },
    Flags {
        names: Vec<String>,
    },
    Enum {
        names: Vec<String>,
    },
}

/// A field within a WIT record type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldSchema {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: WitType,
}

/// A case within a WIT variant type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseSchema {
    pub name: String,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub ty: Option<WitType>,
}

/// A named + typed parameter or return value.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamSchema {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: WitType,
    /// Human-readable description from `///` doc comment in WIT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Full signature of an exported function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSchema {
    pub name: String,
    pub params: Vec<ParamSchema>,
    pub results: Vec<ParamSchema>,
    /// Human-readable description from `///` doc comment in WIT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Developer-set per-call API fee (`x-privasys.price`), copied from the
    /// measured permissions at load time so clients discover the ATTESTED
    /// price on the schema they fetch from the enclave itself — the price a
    /// caller consents to is the price the runtime will charge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price: Option<PriceRule>,
}

/// An exported interface containing one or more functions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceSchema {
    pub name: String,
    pub functions: Vec<FunctionSchema>,
    /// Human-readable description from `///` doc comment in WIT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Complete typed API schema for a WASM app.
///
/// Generated from the WIT type information at load time and persisted
/// in the sealed KV store alongside the app metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSchema {
    /// App identifier.
    pub name: String,
    /// SNI hostname.
    pub hostname: String,
    /// Root-level exported functions (not inside any interface).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FunctionSchema>,
    /// Exported interfaces with their functions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<InterfaceSchema>,
    /// Whether MCP tool generation is enabled for this app.
    #[serde(default = "default_true")]
    pub mcp_enabled: bool,
    /// The hosts this app may connect out to (its attested `@egress`
    /// allowlist), so a client can read it from the enclave itself. `None`:
    /// anywhere; empty: nowhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<Vec<String>>,
}

fn default_true() -> bool {
    true
}

impl AppSchema {
    /// Build the exports routing table from the schema.
    ///
    /// Returns `(function_name, (param_count, result_count))` pairs
    /// suitable for the [`LoadedApp`](crate::registry::LoadedApp) exports map.
    pub fn to_exports_map(&self) -> std::collections::BTreeMap<String, (usize, usize)> {
        let mut map = std::collections::BTreeMap::new();
        for f in &self.functions {
            map.insert(f.name.clone(), (f.params.len(), f.results.len()));
        }
        for iface in &self.interfaces {
            for f in &iface.functions {
                let qualified = format!("{}/{}", iface.name, f.name);
                map.insert(qualified, (f.params.len(), f.results.len()));
            }
        }
        map
    }

    /// Find the schema for a function by name (root or qualified).
    pub fn find_function(&self, name: &str) -> Option<&FunctionSchema> {
        // Check root functions first.
        if let Some(f) = self.functions.iter().find(|f| f.name == name) {
            return Some(f);
        }
        // Check qualified interface/function names.
        for iface in &self.interfaces {
            for f in &iface.functions {
                let qualified = format!("{}/{}", iface.name, f.name);
                if qualified == name {
                    return Some(f);
                }
            }
        }
        None
    }

    /// Generate an MCP tool manifest from the schema.
    ///
    /// Each exported function becomes an [`McpTool`] with a JSON Schema
    /// `inputSchema` derived from its WIT parameter types.
    pub fn to_mcp_manifest(&self) -> McpToolManifest {
        let mut tools = Vec::new();

        for f in &self.functions {
            tools.push(function_to_mcp_tool(&f.name, f));
        }
        for iface in &self.interfaces {
            for f in &iface.functions {
                let qualified = format!("{}/{}", iface.name, f.name);
                tools.push(function_to_mcp_tool(&qualified, f));
            }
        }

        McpToolManifest {
            name: self.name.clone(),
            tools,
        }
    }
}

/// Convert a [`FunctionSchema`] to an [`McpTool`] with JSON Schema input.
fn function_to_mcp_tool(name: &str, func: &FunctionSchema) -> McpTool {
    let mut properties = serde_json::Map::new();
    let mut required = Vec::new();

    for p in &func.params {
        let mut schema = wit_type_to_json_schema(&p.ty);
        if let Some(ref desc) = p.description {
            if let serde_json::Value::Object(ref mut m) = schema {
                m.insert(
                    "description".into(),
                    serde_json::Value::String(desc.clone()),
                );
            }
        }
        properties.insert(p.name.clone(), schema);
        // All WIT params are required unless the type is option.
        if !matches!(p.ty, WitType::Option { .. }) {
            required.push(serde_json::Value::String(p.name.clone()));
        }
    }

    let input_schema = serde_json::json!({
        "type": "object",
        "properties": properties,
        "required": required,
    });

    McpTool {
        name: name.to_string(),
        description: func.description.clone(),
        input_schema,
    }
}

/// Convert a [`WitType`] to a JSON Schema value.
fn wit_type_to_json_schema(ty: &WitType) -> serde_json::Value {
    match ty {
        WitType::Bool => serde_json::json!({ "type": "boolean" }),
        WitType::U8
        | WitType::U16
        | WitType::U32
        | WitType::U64
        | WitType::S8
        | WitType::S16
        | WitType::S32
        | WitType::S64 => {
            serde_json::json!({ "type": "integer" })
        }
        WitType::Float32 | WitType::Float64 => {
            serde_json::json!({ "type": "number" })
        }
        WitType::Char | WitType::String => {
            serde_json::json!({ "type": "string" })
        }
        WitType::List { element } => serde_json::json!({
            "type": "array",
            "items": wit_type_to_json_schema(element),
        }),
        WitType::Option { inner } => {
            let inner_schema = wit_type_to_json_schema(inner);
            serde_json::json!({
                "anyOf": [inner_schema, { "type": "null" }]
            })
        }
        WitType::Result { ok, err } => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), serde_json::Value::String("object".into()));
            let mut props = serde_json::Map::new();
            if let Some(ok_ty) = ok {
                props.insert("ok".into(), wit_type_to_json_schema(ok_ty));
            }
            if let Some(err_ty) = err {
                props.insert("err".into(), wit_type_to_json_schema(err_ty));
            }
            obj.insert("properties".into(), serde_json::Value::Object(props));
            serde_json::Value::Object(obj)
        }
        WitType::Record { fields } => {
            let mut props = serde_json::Map::new();
            let mut req = Vec::new();
            for f in fields {
                props.insert(f.name.clone(), wit_type_to_json_schema(&f.ty));
                req.push(serde_json::Value::String(f.name.clone()));
            }
            serde_json::json!({
                "type": "object",
                "properties": props,
                "required": req,
            })
        }
        WitType::Tuple { elements } => {
            let items: Vec<serde_json::Value> =
                elements.iter().map(wit_type_to_json_schema).collect();
            serde_json::json!({
                "type": "array",
                "prefixItems": items,
                "items": false,
            })
        }
        WitType::Enum { names } => serde_json::json!({
            "type": "string",
            "enum": names,
        }),
        WitType::Variant { cases } => {
            let one_of: Vec<serde_json::Value> = cases
                .iter()
                .map(|c| {
                    if let Some(ref t) = c.ty {
                        serde_json::json!({
                            "type": "object",
                            "properties": {
                                "tag": { "const": c.name },
                                "value": wit_type_to_json_schema(t),
                            },
                            "required": ["tag", "value"],
                        })
                    } else {
                        serde_json::json!({
                            "type": "object",
                            "properties": {
                                "tag": { "const": c.name },
                            },
                            "required": ["tag"],
                        })
                    }
                })
                .collect();
            serde_json::json!({ "oneOf": one_of })
        }
        WitType::Flags { names } => serde_json::json!({
            "type": "array",
            "items": { "type": "string", "enum": names },
            "uniqueItems": true,
        }),
    }
}

#[cfg(test)]
mod envelope_tests {
    use super::WasmEnvelope;

    fn parse(s: &str) -> Result<WasmEnvelope, serde_json::Error> {
        serde_json::from_str(s)
    }

    #[test]
    fn a_fido2_body_never_parses_as_a_wasm_command() {
        // The security review's example: a manager command riding in a
        // FIDO2 message.
        assert!(parse(r#"{"type":"register_begin","wasm_unload":{"name":"x"}}"#).is_err());
        assert!(parse(r#"{"type":"register_begin"}"#).is_err());
    }

    #[test]
    fn one_command_parses_and_counts_one() {
        let e = parse(r#"{"wasm_unload":{"name":"x"}}"#).unwrap();
        assert_eq!(e.command_count(), 1);
        let e = parse(r#"{"wasm_list":{}}"#).unwrap();
        assert_eq!(e.command_count(), 1);
    }

    #[test]
    fn several_commands_count_more_than_one() {
        let e = parse(r#"{"wasm_list":{},"wasm_unload":{"name":"x"}}"#).unwrap();
        assert_eq!(e.command_count(), 2);
    }

    #[test]
    fn an_empty_body_carries_no_command() {
        assert_eq!(parse("{}").unwrap().command_count(), 0);
    }
}
