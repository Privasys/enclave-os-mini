// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Vault-backed KEK lifecycle for WASM apps (Part 2 of the key-rotation work).
//!
//! The management-service is the **directory** (`GET /api/v1/vaults`) and the
//! authority that authors the owner-bound policy: at deploy it asks the IdP to
//! sign the policy into a **key-creation grant** (scoped to the app, bound to
//! this enclave's attested app-id) and delivers it in `wasm_load`. The enclave
//! holds the material; it never sees the directory's secrets and the directory
//! never learns which vaults hold the shares.
//!
//! - [`discover`] picks K vaults from the active constellation.
//! - [`resolve_or_provision`] — on first boot, generate the KEK, Shamir-split
//!   it, and `CreateKey` one share per vault presenting the grant; on later
//!   loads, dial each vault, `ExportKey`, and Shamir-combine the largest
//!   same-generation quorum. Fails CLOSED on a policy denial (the upgrade gate)
//!   so a stale measurement never splits the key's generations.
//!
//! The client certificate presented to each vault is minted by the OS-owned
//! [`enclave_os_egress::EnclaveClientCertSigner`]; the directory quote by the
//! OS-owned [`enclave_os_egress::EnclaveAttestationProvider`]. This module only
//! names the (OS-derived) identity; it never sees CA or quote material directly.

use std::format;
use std::string::String;
use std::vec::Vec;

use serde::{Deserialize, Serialize};

use enclave_os_egress::{
    enclave_attestation_quote, https_fetch, mozilla_root_store, root_store_from_der,
    ClientCertIdentity, RaTlsPolicy, ReportDataBinding, RootCertStore, TeeType,
};

use enclave_os_common::hex::hex_decode;

use crate::kek_material::{
    best_group, decode_share, encode_share, new_generation, push_share, shamir_reconstruct,
    to_kek, KeyOrigin, Share,
};
pub use crate::kek_material::KEK_SIZE;

/// Cap on how many vaults a single key's shares are spread across. The active
/// constellation is small (N=4 today); this only bites if the directory ever
/// returns a very large enabled set. The directory already shuffles, so taking a
/// prefix is the random pick.
const MAX_SHARE_VAULTS: usize = 8;

// ===========================================================================
//  Sealed selection (persisted in AppMeta, MRENCLAVE-sealed)
// ===========================================================================

/// The enclave's *selection*: which K vaults hold this app's KEK shares, plus
/// what it takes to reconstruct from them. Sensitive (it names the vaults), so
/// it is MRENCLAVE-sealed in `AppMeta` — never on the host or the wire. The KEK
/// material itself lives only in the vaults (Shamir-split) and in TEE memory.
#[derive(Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    /// The selected constellation endpoints, `"host:port"` each.
    pub endpoints: Vec<String>,
    /// Shamir k (any k of n shares reconstruct). Zero means 2.
    pub threshold: usize,
    /// Pins the vault enclave build (32-byte MRENCLAVE). On a later load, if the
    /// active constellation's mrenclave differs from this, the enclave migrates
    /// onto the new vaults (re-provision on vault upgrade).
    pub mrenclave: [u8; 32],
    /// Attestation server URLs that must each confirm a vault's quote.
    pub attestation_servers: Vec<String>,
    /// DER trust anchors the vault's RA-TLS leaf chains to (from the directory).
    pub ca_roots_der: Vec<Vec<u8>>,
    /// OIDC issuer the owner principal authenticates against (from the directory,
    /// e.g. `https://privasys.id`). Only needed to re-author on migration.
    #[serde(default)]
    pub oidc_issuer: String,
    /// Intel TCB statuses accepted (beyond the secure floor) when verifying the
    /// VAULTS' quotes on this leg — from the constellation's
    /// `acceptable_tcb_statuses`. Empty (incl. every pre-existing sealed
    /// selection) = no TCB acceptance check on the dial, matching the
    /// constellation-unset case; `Revoked` is rejected by the egress gate
    /// whenever enforcement is on.
    #[serde(default)]
    pub acceptable_tcb_statuses: Vec<String>,
    /// The app's insights digest (OID 4.4), presented on every dial with
    /// this selection. Set at each fresh load from the owner-approved
    /// decision; `None` (an older sealed selection) presents the off digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insights_digest: Option<[u8; 32]>,
}

impl VaultConfig {
    fn threshold(&self) -> usize {
        if self.threshold == 0 {
            2
        } else {
            self.threshold
        }
    }

    /// Build a config from caller-supplied constellation addressing (the
    /// cross-constellation migration path: management-service passes the
    /// TARGET constellation's coordinates inline, exactly like the container
    /// rotate request). Addressing is not trust: the vaults still have to
    /// pass RA-TLS against `mrenclave_hex` + the attestation server, and the
    /// key policy inside them stays the authorisation boundary.
    pub fn from_parts(
        endpoints: Vec<String>,
        mrenclave_hex: &str,
        attestation_server: &str,
        ca_roots_hex: &[String],
        threshold: usize,
        oidc_issuer: &str,
        acceptable_tcb_statuses: Vec<String>,
    ) -> Result<VaultConfig, String> {
        if endpoints.is_empty() {
            return Err("vaultkey: target constellation has no endpoints".into());
        }
        let mrenclave = parse_mrenclave(mrenclave_hex)?;
        if attestation_server.is_empty() {
            return Err("vaultkey: target constellation has no attestation server".into());
        }
        let ca_roots_der: Vec<Vec<u8>> = ca_roots_hex.iter().filter_map(|h| hex_decode(h)).collect();
        if ca_roots_der.is_empty() {
            return Err(
                "vaultkey: target constellation has no CA roots (cannot trust vault leaves)".into(),
            );
        }
        Ok(VaultConfig {
            endpoints,
            threshold: threshold.max(2),
            mrenclave,
            attestation_servers: std::vec![attestation_server.to_string()],
            ca_roots_der,
            oidc_issuer: oidc_issuer.to_string(),
            acceptable_tcb_statuses,
            insights_digest: None,
        })
    }
}

// ===========================================================================
//  Directory (GET /api/v1/vaults) — phonebook, fetched by the enclave itself
// ===========================================================================

/// What the enclave parses from the directory. Unknown fields are ignored.
#[derive(Deserialize)]
struct DirectoryResponse {
    constellation: Option<DirConstellation>,
    #[serde(default)]
    vaults: Vec<DirVault>,
}

#[derive(Deserialize)]
struct DirConstellation {
    /// Hex MRENCLAVE every vault in the constellation runs.
    mrenclave: String,
    attestation_server: String,
    #[serde(default)]
    oidc_issuer: String,
    #[serde(default)]
    threshold: Option<usize>,
    /// Hex DER trust anchors the vault leaves chain to. Added to the directory
    /// for the enclave-driven path (inc.4); empty on an older directory.
    #[serde(default)]
    ca_roots: Vec<String>,
    /// Constellation's acceptable Intel TCB statuses (empty on an older
    /// directory = no enforcement on the dial).
    #[serde(default)]
    acceptable_tcb_statuses: Vec<String>,
}

#[derive(Deserialize)]
struct DirVault {
    host: String,
    port: u16,
}

/// Fetch the active constellation + a shuffled vault list, authenticating to the
/// management-service by a fresh, timestamp-bound SGX quote. No challenge
/// round-trip: the directory is a read-only phonebook (the SDK re-verifies every
/// vault's own quote regardless), so binding a coarse timestamp — which lets the
/// server bound replay to a small window — is sufficient. The quote rides in a
/// request header, not the TLS layer, so it survives the TLS-terminating LB.
fn fetch_directory(
    mgmt_url: &str,
    environment: &str,
) -> Result<(DirConstellation, Vec<DirVault>), String> {
    let base = mgmt_url.trim_end_matches('/');
    // mgmt-service has a normal (publicly-trusted) TLS cert — verify it against
    // the Mozilla roots; no RA-TLS policy (it is not an attested peer).
    let roots = mozilla_root_store();

    // Bind the current time (big-endian u64) into the quote's ReportData; send
    // the same value in a header so the server can check freshness and confirm
    // the quote is not a replay of an older one.
    let ts = enclave_os_common::ocall::get_current_time()
        .map_err(|_| String::from("no trusted time to bind into the directory quote"))?;
    let quote = enclave_attestation_quote(&ts.to_be_bytes())
        .ok_or("no attestation provider registered (cannot authenticate to directory)")?;
    let quote_b64 = b64url_nopad_encode(&quote);

    let dir_url = format!("{base}/api/v1/vaults?environment={environment}");
    let headers = std::vec![
        (String::from("X-Attestation-Timestamp"), format!("{ts}")),
        (String::from("X-Attestation-Quote"), quote_b64),
    ];
    let resp = https_fetch("GET", &dir_url, &headers, None, roots, None)?;
    if resp.status < 200 || resp.status >= 300 {
        return Err(format!("directory HTTP {}", resp.status));
    }
    let dir: DirectoryResponse =
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode directory: {e}"))?;
    let con = dir
        .constellation
        .ok_or("directory has no active vault constellation")?;
    if dir.vaults.is_empty() {
        return Err("directory returned no vaults".into());
    }
    Ok((con, dir.vaults))
}

// ===========================================================================
//  Vault wire types (subset of the HSM protocol — POST /data, JSON)
// ===========================================================================

/// Externally-tagged to match the server's `VaultRequest` enum. The enclave
/// reconstructs (`ExportKey`) and, on first boot, creates the key in one call
/// (`CreateKey`) presenting the platform-minted grant, which carries the
/// owner-authored policy.
#[derive(Serialize)]
enum VaultRequest {
    ExportKey {
        handle: String,
    },
    CreateKey {
        handle: String,
        material_b64: String,
        grant: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        predecessor: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        policy: Option<serde_json::Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        policy_version: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_billing_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        carried_exportable: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        carried_key_type: Option<serde_json::Value>,
        /// With a carried policy: take the grant's policy instead, which the
        /// vault accepts only if it allows nothing the carried one did not.
        #[serde(skip_serializing_if = "is_false")]
        narrow: bool,
    },
    GetPolicy {
        handle: String,
    },
    GetKeyInfo {
        handle: String,
    },
    GetVaultIdentity,
    FreezeForCarry {
        handle: String,
        policy_version: u32,
        seconds: u64,
    },
    DiscardCarry {
        handle: String,
    },
}

/// Subset of the server's `VaultResponse` we care about.
#[derive(Deserialize, Default)]
struct VaultResponse {
    #[serde(rename = "KeyMaterial")]
    key_material: Option<KeyMaterialResp>,
    #[serde(rename = "KeyCreated")]
    key_created: Option<KeyCreatedResp>,
    #[serde(rename = "Policy")]
    policy: Option<PolicyResp>,
    #[serde(rename = "VaultIdentity")]
    vault_identity: Option<VaultIdentityResp>,
    #[serde(rename = "KeyInfo")]
    key_info: Option<KeyInfoResp>,
    #[serde(rename = "CarryFrozen")]
    carry_frozen: Option<serde_json::Value>,
    #[serde(rename = "Error")]
    error: Option<String>,
}

/// `GetKeyInfo` response: what a carried create must keep of the source key.
#[derive(Deserialize)]
struct KeyInfoResp {
    key_type: serde_json::Value,
    exportable: bool,
    /// Who created the key (key-creator-v1, wire formats §17), kept raw so a
    /// kind this build does not know never breaks the other readers of
    /// `GetKeyInfo`; [`check_own_creator`] parses it strictly.
    #[serde(default)]
    creator: Option<serde_json::Value>,
}

/// `GetPolicy` response: the policy is walked generically (we only
/// need the Tees measurement set), so it stays a raw value.
#[derive(Deserialize)]
struct PolicyResp {
    policy: serde_json::Value,
    #[serde(default)]
    policy_version: u32,
}

/// `GetVaultIdentity` response (formats §1): what a renewal needs of it.
#[derive(Deserialize)]
struct VaultIdentityResp {
    member_id: String,
    billing_id: String,
    #[serde(default)]
    capabilities: Vec<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// The capability a vault build publishes when it accepts a narrowed carry.
pub const CAPABILITY_CARRY_NARROW: &str = "carry-narrow-v1";

/// Where a new generation's policy comes from (formats §9), sent with its
/// `CreateKey`: the predecessor on the same vaults, or the policy carried
/// from the source vaults with its version and the source's billing id.
pub struct Renewal {
    predecessor: Option<String>,
    policy: Option<serde_json::Value>,
    policy_version: Option<u32>,
    source_billing_id: Option<String>,
    carried_exportable: Option<bool>,
    carried_key_type: Option<serde_json::Value>,
    /// Ask the vault to take the grant's (narrower) policy.
    narrow: bool,
}

impl Renewal {
    /// Whether this renewal asks the vaults for the grant's narrower policy.
    pub fn narrows(&self) -> bool {
        self.narrow
    }
}

/// The source key's type and exportable flag, from EVERY source vault, which
/// must agree: a carried create keeps both (Security).
fn read_key_shape(
    cfg: &VaultConfig,
    handle: &str,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<(serde_json::Value, bool), String> {
    let root_store = root_store_from_der(cfg.ca_roots_der.iter().cloned())
        .map_err(|e| format!("vaultkey: bad CA roots: {e}"))?;
    let policy = build_ratls_policy(cfg, code_hash, app_id)?;
    let mut found: Option<(serde_json::Value, bool)> = None;
    for ep in &cfg.endpoints {
        let req = VaultRequest::GetKeyInfo { handle: handle.into() };
        let info = match call_vault_response(ep, &req, &root_store, &policy) {
            Ok(Some(vr)) => vr
                .key_info
                .ok_or_else(|| format!("vaultkey: {ep} returned no key info for {handle:?}"))?,
            Ok(None) => return Err(format!("vaultkey: {ep} does not answer GetKeyInfo")),
            Err(e) => return Err(format!("vaultkey: {ep} GetKeyInfo for {handle:?}: {e}")),
        };
        match &found {
            None => found = Some((info.key_type, info.exportable)),
            Some((t, x)) if *t == info.key_type && *x == info.exportable => {}
            Some(_) => {
                return Err(format!("vaultkey: the source vaults disagree on {handle:?}'s type"))
            }
        }
    }
    found.ok_or_else(|| "vaultkey: no source vault".into())
}

// ===========================================================================
//  Who created a key (key-creator-v1, plans/key-creator-record.md)
// ===========================================================================

/// A key's creator as a vault recorded it (wire formats §17). Parsed strictly:
/// an unknown kind or field is not this app's own creator.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum KeyCreator {
    Tee {
        app_id: String,
        tee: String,
        measurement: String,
        #[serde(default)]
        rtmr1: Option<String>,
        #[serde(default)]
        rtmr2: Option<String>,
        #[serde(default)]
        workload_digest: Option<String>,
        grant_sub: String,
        grant_platform: String,
    },
    HolderOfKey {
        cnf: String,
        grant_sub: String,
        grant_platform: String,
    },
}

/// What this enclave knows of itself, never taken from a key or its policy:
/// the app-id it presents (from its own sealed load) and the MRENCLAVE it
/// runs under (from its own report). Lowercase hex.
pub struct OwnIdentity {
    pub app_id: String,
    pub measurement: String,
}

impl OwnIdentity {
    /// This enclave's own identity for `app_id`: refused without an app-id
    /// (a vault never records a TEE creator without one) or a measurement.
    pub fn current(app_id: Option<&[u8]>) -> Result<Self, String> {
        let app_id = app_id
            .filter(|a| !a.is_empty())
            .ok_or("vaultkey: this app has no app-id, so a key found at a new handle cannot be shown to be its own")?;
        let mr = enclave_os_egress::enclave_self_mrenclave()
            .ok_or("vaultkey: this enclave's own measurement is unavailable")?;
        Ok(Self {
            app_id: enclave_os_common::hex::hex_encode(app_id).to_lowercase(),
            measurement: enclave_os_common::hex::hex_encode(&mr).to_lowercase(),
        })
    }
}

/// The rule for a path that expected a NEW key and found one already there:
/// adopt it only if every member of the group answered with a TEE creator,
/// all identical, naming this app's own app-id and this enclave's own
/// measurement (SGX: no RTMRs). `creators` holds one entry per member of the
/// group, in any order; a member that did not answer, or answered without a
/// creator, is `None`. A list of any other length is refused, so a list built
/// from the answers alone can never pass. Holder-of-key creators are refused.
fn check_own_creator(
    handle: &str,
    members: usize,
    creators: &[Option<serde_json::Value>],
    own: &OwnIdentity,
) -> Result<(), String> {
    let refuse = |why: String| {
        Err(format!(
            "vaultkey: a key already exists at {handle:?}, where a new one was expected, and it \
             was not created by this app's own enclave ({why}); nothing was adopted. The owner \
             deletes the key and retries"
        ))
    };
    if members == 0 {
        return refuse("the group has no members".into());
    }
    if creators.len() != members {
        return refuse(format!("{} answers for {members} members", creators.len()));
    }
    if own.app_id.is_empty() || own.measurement.is_empty() {
        return refuse("this enclave's own identity is incomplete".into());
    }
    let mut first: Option<KeyCreator> = None;
    for (i, raw) in creators.iter().enumerate() {
        let Some(raw) = raw else {
            return refuse(format!(
                "member {i} gave no creator: unreachable, an earlier vault build, or a key from before the record"
            ));
        };
        let c: KeyCreator = match serde_json::from_value(raw.clone()) {
            Ok(c) => c,
            Err(e) => return refuse(format!("member {i} gave a creator this build cannot read: {e}")),
        };
        if let KeyCreator::HolderOfKey { cnf, grant_sub, grant_platform } = &c {
            return refuse(format!(
                "member {i} says certificate {cnf} created it, for {grant_sub} on {grant_platform}"
            ));
        }
        match &first {
            None => first = Some(c),
            Some(f) if *f == c => {}
            Some(_) => return refuse("the members disagree on its creator".into()),
        }
    }
    let Some(KeyCreator::Tee { app_id, tee, measurement, rtmr1, rtmr2, .. }) = first else {
        return refuse("no creator".into());
    };
    let eq = |a: &str, b: &str| a.trim().eq_ignore_ascii_case(b.trim());
    if !eq(&app_id, &own.app_id) {
        return refuse(format!("it was created by app {app_id}"));
    }
    if !eq(&tee, "sgx") || rtmr1.is_some() || rtmr2.is_some() || !eq(&measurement, &own.measurement) {
        return refuse(format!("it was created by {tee} enclave {measurement}"));
    }
    Ok(())
}

/// A group that names one vault twice would have it counted, and asked, twice,
/// so "every member" would pass with fewer distinct vaults. Endpoints are
/// compared as trimmed, lowercase `host:port`.
fn refuse_duplicate_endpoints(endpoints: &[String]) -> Result<(), String> {
    let mut seen: Vec<String> = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        let n = norm_endpoint(ep)?;
        if seen.contains(&n) {
            return Err(format!(
                "vaultkey: the vault group names {n} more than once, so its key's creator cannot be judged"
            ));
        }
        seen.push(n);
    }
    Ok(())
}

/// Ask EVERY member of `cfg` who created `handle`, and apply
/// [`check_own_creator`]. A member that fails to answer counts as no creator.
pub fn confirm_own_creator(
    cfg: &VaultConfig,
    handle: &str,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<(), String> {
    let own = OwnIdentity::current(app_id)?;
    refuse_duplicate_endpoints(&cfg.endpoints)?;
    let root_store = root_store_from_der(cfg.ca_roots_der.iter().cloned())
        .map_err(|e| format!("vaultkey: bad CA roots: {e}"))?;
    let policy = build_ratls_policy(cfg, code_hash, app_id)?;
    let creators: Vec<Option<serde_json::Value>> = cfg
        .endpoints
        .iter()
        .map(|ep| {
            let req = VaultRequest::GetKeyInfo { handle: handle.into() };
            match call_vault_response(ep, &req, &root_store, &policy) {
                Ok(Some(vr)) => vr.key_info.and_then(|i| i.creator),
                _ => None,
            }
        })
        .collect();
    check_own_creator(handle, cfg.endpoints.len(), &creators, &own)
}

/// A constellation's identity: its sorted member ids and its one billing id,
/// or `None` when its vaults predate step 1 (no identity call).
struct ConstellationIdentity {
    members: Vec<String>,
    billing_id: String,
    /// Every member publishes [`CAPABILITY_CARRY_NARROW`].
    narrow_capable: bool,
}

/// Send one request and return the decoded response. A vault that does not
/// know the request echoes it back (the runtime's fallback for unhandled
/// data): that is reported as `Ok(None)`.
fn call_vault_response(
    endpoint: &str,
    req: &VaultRequest,
    root_store: &RootCertStore,
    policy: &RaTlsPolicy,
) -> Result<Option<VaultResponse>, String> {
    let body = serde_json::to_vec(req).map_err(|e| format!("marshal request: {e}"))?;
    let url = format!("https://{endpoint}/data");
    let resp = https_fetch("POST", &url, &[], Some(&body), root_store, Some(policy))?;
    if resp.status < 200 || resp.status >= 300 {
        return Err(format!("vault HTTP {}", resp.status));
    }
    if resp.body.trim_ascii() == body.as_slice() {
        return Ok(None);
    }
    let vr: VaultResponse =
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode response: {e}"))?;
    if let Some(msg) = vr.error {
        return Err(msg);
    }
    Ok(Some(vr))
}

/// Ask every vault of `cfg` for its identity. All must answer alike: every one
/// knows the call (step 1 or later) with one billing id, or none does.
fn constellation_identity(
    cfg: &VaultConfig,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<Option<ConstellationIdentity>, String> {
    let root_store = root_store_from_der(cfg.ca_roots_der.iter().cloned())
        .map_err(|e| format!("vaultkey: bad CA roots: {e}"))?;
    let policy = build_ratls_policy(cfg, code_hash, app_id)?;
    let mut members = Vec::new();
    let mut billing: Option<String> = None;
    let mut v1 = 0usize;
    let mut narrow_capable = true;
    for ep in &cfg.endpoints {
        match call_vault_response(ep, &VaultRequest::GetVaultIdentity, &root_store, &policy)? {
            None => v1 += 1,
            Some(vr) => {
                let id = vr
                    .vault_identity
                    .ok_or_else(|| format!("vaultkey: {ep} returned no identity"))?;
                match &billing {
                    None => billing = Some(id.billing_id),
                    Some(b) if *b == id.billing_id => {}
                    Some(_) => {
                        return Err("vaultkey: the constellation's vaults disagree on billing".into())
                    }
                }
                narrow_capable &= id.capabilities.iter().any(|c| c == CAPABILITY_CARRY_NARROW);
                members.push(id.member_id);
            }
        }
    }
    if v1 == cfg.endpoints.len() {
        return Ok(None);
    }
    if v1 > 0 {
        return Err("vaultkey: the constellation mixes vault builds with and without the identity call".into());
    }
    members.sort();
    members.dedup();
    if members.len() != cfg.endpoints.len() {
        return Err("vaultkey: two endpoints answered with the same member id".into());
    }
    Ok(Some(ConstellationIdentity {
        members,
        billing_id: billing.unwrap_or_default(),
        narrow_capable,
    }))
}

/// How long a carry freezes its source key against widening (the vault's
/// maximum is 600 s).
const CARRY_FREEZE_SECONDS: u64 = 600;

/// Freeze `handle` on every source vault at `policy_version` for the carry.
/// Widening changes then wait; narrowing ones still apply and move the
/// version. The freeze only spares a redo: the re-read after the write is the
/// check that catches any change. A vault built before the freeze does not
/// know the request and echoes it unanswered: the carry then runs unfrozen,
/// relying on the re-read, and says so (Ok(false)). Any refusal by a vault
/// that knows the request (a stale version, a freeze already held, the hourly
/// limit) fails the carry. Returns whether every vault froze the key.
pub fn freeze_for_carry(
    cfg: &VaultConfig,
    handle: &str,
    policy_version: u32,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<bool, String> {
    let root_store = root_store_from_der(cfg.ca_roots_der.iter().cloned())
        .map_err(|e| format!("vaultkey: bad CA roots: {e}"))?;
    let policy = build_ratls_policy(cfg, code_hash, app_id)?;
    let mut all_frozen = true;
    for ep in &cfg.endpoints {
        let req = VaultRequest::FreezeForCarry {
            handle: handle.into(),
            policy_version,
            seconds: CARRY_FREEZE_SECONDS,
        };
        match call_vault_response(ep, &req, &root_store, &policy) {
            Ok(Some(vr)) if vr.carry_frozen.is_some() => {}
            // An older build: it does not know the request.
            Ok(None) => all_frozen = false,
            Ok(Some(_)) => return Err(format!("vaultkey: {ep} did not freeze {handle:?} for the carry")),
            Err(e) => return Err(format!("vaultkey: {ep} refused to freeze {handle:?} for the carry: {e}")),
        }
    }
    Ok(all_frozen)
}

/// Discard a just-carried, unused generation on every target vault, after the
/// source changed during the carry. Returns the vaults that refused (their
/// copy stays, and is logged as a stale key generation).
pub fn discard_carry(cfg: &VaultConfig, handle: &str, code_hash: &[u8], app_id: Option<&[u8]>) -> Vec<String> {
    let mut refused = Vec::new();
    let root_store = match root_store_from_der(cfg.ca_roots_der.iter().cloned()) {
        Ok(r) => r,
        Err(_) => return cfg.endpoints.clone(),
    };
    let policy = match build_ratls_policy(cfg, code_hash, app_id) {
        Ok(p) => p,
        Err(_) => return cfg.endpoints.clone(),
    };
    for ep in &cfg.endpoints {
        let req = VaultRequest::DiscardCarry { handle: handle.into() };
        let body = match serde_json::to_vec(&req) {
            Ok(b) => b,
            Err(_) => {
                refused.push(ep.clone());
                continue;
            }
        };
        let url = format!("https://{ep}/data");
        let ok = match https_fetch("POST", &url, &[], Some(&body), &root_store, Some(&policy)) {
            Ok(r) => (200..300).contains(&r.status) && r.body.trim_ascii() == b"\"KeyDeleted\"",
            Err(_) => false,
        };
        if !ok {
            refused.push(ep.clone());
        }
    }
    refused
}

/// The key's current policy and version, read fresh from every source vault
/// (all must agree), for a carry's check before and after its write.
pub fn source_policy(
    cfg: &VaultConfig,
    handle: &str,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<(serde_json::Value, u32), String> {
    read_current_policy(cfg, handle, code_hash, app_id)
}

/// The key's current policy and version, read fresh from the source vaults:
/// EVERY source vault must answer, and all must agree (Security). A threshold
/// that answers could all hold the version from before a partial update, and
/// carrying it would quietly undo the owner's change.
fn read_current_policy(
    cfg: &VaultConfig,
    handle: &str,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<(serde_json::Value, u32), String> {
    let root_store = root_store_from_der(cfg.ca_roots_der.iter().cloned())
        .map_err(|e| format!("vaultkey: bad CA roots: {e}"))?;
    let policy = build_ratls_policy(cfg, code_hash, app_id)?;
    let mut found: Option<(serde_json::Value, u32)> = None;
    let mut answered = 0usize;
    for ep in &cfg.endpoints {
        let req = VaultRequest::GetPolicy { handle: handle.into() };
        let vr = match call_vault_response(ep, &req, &root_store, &policy) {
            Ok(Some(vr)) => vr,
            Ok(None) => return Err(format!("vaultkey: {ep} does not answer GetPolicy")),
            Err(e) => {
                return Err(format!(
                    "vaultkey: {ep} did not return {handle:?}'s policy ({e}); every source vault \
                     must answer before the policy is carried"
                ))
            }
        };
        let Some(p) = vr.policy else {
            return Err(format!("vaultkey: {ep} returned no policy for {handle:?}"));
        };
        match &found {
            None => found = Some((p.policy, p.policy_version)),
            Some((v, n)) if *v == p.policy && *n == p.policy_version => {}
            Some(_) => {
                return Err(format!(
                    "vaultkey: the source vaults disagree on {handle:?}'s policy; not carrying it"
                ))
            }
        }
        answered += 1;
    }
    match found {
        Some(f) if answered == cfg.endpoints.len() => Ok(f),
        _ => Err(format!(
            "vaultkey: {answered} of {} source vaults returned {handle:?}'s policy",
            cfg.endpoints.len()
        )),
    }
}

/// The step 1 interim billing id (formats §1), for a source vault built before
/// the identity call: hex SHA-256 of "privasys-billing-implicit-v0\n" iss "\n" aud.
pub fn implicit_billing_id(issuer: &str, audience: &str) -> String {
    let d = ring::digest::digest(
        &ring::digest::SHA256,
        format!("privasys-billing-implicit-v0\n{issuer}\n{audience}").as_bytes(),
    );
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Decide where the new generation's policy comes from (formats §9):
///   - target vaults built before step 1: `None`, the grant's policy, as before;
///   - the same vaults and a renewal: in place, naming the predecessor;
///   - otherwise (a move, or a rotation): the policy read fresh from the source
///     vaults, carried with its version and the source's billing id.
pub fn plan_renewal(
    old_cfg: &VaultConfig,
    new_cfg: &VaultConfig,
    old_handle: &str,
    renew: bool,
    source_oidc: Option<&(String, String)>,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
    narrow_grant: Option<&str>,
) -> Result<Option<Renewal>, String> {
    let Some(target) = constellation_identity(new_cfg, code_hash, app_id)? else {
        if narrow_grant.is_some() {
            return Err("vaultkey: narrow: the target vaults predate the renewal protocol".into());
        }
        return Ok(None);
    };
    // A narrowed renewal: every target member must accept it (else members
    // would end up with different policies), the grant's policy must still
    // let this enclave read its key, and it always carries the source policy
    // with its predecessor, which is what the vault narrows against.
    let source = constellation_identity(old_cfg, code_hash, app_id)?;
    let same_group = source.as_ref().map(|s| &s.members) == Some(&target.members);
    // A renewal never fails because of narrowing (Security): whenever the
    // vaults should not be asked to narrow, the renewal goes ahead plainly,
    // answers narrowed: false, and the reason is logged.
    let narrow = match narrow_grant {
        None => false,
        Some(grant) => {
            let reason = if !renew {
                Some("only a renewal is narrowed".to_string())
            } else if same_group {
                // On the same members the vault records a carried create
                // only for its audit, so the predecessor, with its wider
                // rules, could never be retired. Narrowing needs a move to
                // another group, whose retirement takes the old generation.
                Some("same group: narrowing needs a move".to_string())
            } else if !target.narrow_capable {
                // An older build drops the unknown field and keeps the
                // carried policy: narrowing on some members only would leave
                // the group with different policies.
                Some("not every target vault accepts a narrowed carry".to_string())
            } else {
                match enclave_os_egress::enclave_self_mrenclave() {
                    None => Some("this enclave's own measurement is unavailable".to_string()),
                    Some(own) => check_narrowed_grant(grant, &own).err(),
                }
            };
            match reason {
                None => true,
                Some(why) => {
                    enclave_os_common::enclave_log_info!(
                        "vaultkey: {}: renewing without narrowing: {}",
                        old_handle,
                        why
                    );
                    false
                }
            }
        }
    };
    if renew && !narrow && same_group {
        return Ok(Some(Renewal {
            predecessor: Some(old_handle.to_string()),
            policy: None,
            policy_version: None,
            source_billing_id: None,
            carried_exportable: None,
            carried_key_type: None,
            narrow: false,
        }));
    }
    let source_billing_id = match (&source, source_oidc) {
        (Some(s), _) => s.billing_id.clone(),
        (None, Some((iss, aud))) => implicit_billing_id(iss, aud),
        (None, None) => {
            return Err(
                "vaultkey: the source vaults have no identity call and the command gives no \
                 source issuer and audience; refusing to carry the policy"
                    .into(),
            )
        }
    };
    if source_billing_id != target.billing_id {
        return Err("vaultkey: the source and target are under different billing; keys do not cross".into());
    }
    let (policy, version) = read_current_policy(old_cfg, old_handle, code_hash, app_id)?;
    let (key_type, exportable) = read_key_shape(old_cfg, old_handle, code_hash, app_id)?;
    Ok(Some(Renewal {
        predecessor: if renew { Some(old_handle.to_string()) } else { None },
        policy: Some(policy),
        policy_version: Some(version),
        source_billing_id: Some(source_billing_id),
        carried_exportable: Some(exportable),
        carried_key_type: Some(key_type),
        narrow,
    }))
}

// ---------------------------------------------------------------------------
// Moving a key off a group that lost members (source_gone)
// ---------------------------------------------------------------------------
//
// A renewal or a move reads the key's policy and shape from EVERY source vault
// (read_current_policy, read_key_shape), so a group that lost one member for
// good cannot move its keys at all, though enough members are left to open
// them. `source_gone` names the members that are gone. With it, a renewal moves
// the key on the members left, under the rules of enclave-os-virtual's
// gone.go (b29568d), which Security accepted:
//
//   - A move only: the renewal must name a target group that shares no
//     endpoint and no member id with the source group (gone members
//     included). A rotation does not accept the list, and the old blob and the
//     old generation are kept (a renewal never deletes them).
//   - Every entry must be one of the group's endpoints, named once; the
//     members left must reach the group's threshold (never below 2) and be a
//     majority of the group, counted as distinct endpoints and distinct
//     member ids.
//   - Each gone member is still asked once. It counts as having nothing only
//     if it cannot be reached (an address that now runs another build fails
//     attestation, which is the same thing) or answers, attested, that it has
//     no such key. A tombstone ("key deleted"), the key itself, or any other
//     answer stops the move.
//   - Everything is checked before anything is created on the target.

/// The one spelling of `host:port` used to compare endpoints: host trimmed and
/// in lowercase, port as a plain number (1 to 65535).
fn norm_endpoint(ep: &str) -> Result<String, String> {
    let t = ep.trim();
    let (host, port) = t
        .rsplit_once(':')
        .ok_or_else(|| format!("vaultkey: {ep:?} is not host:port"))?;
    if host.is_empty() {
        return Err(format!("vaultkey: {ep:?} is not host:port"));
    }
    let n: u16 = port
        .parse()
        .map_err(|_| format!("vaultkey: {ep:?} has no valid port"))?;
    if n == 0 {
        return Err(format!("vaultkey: {ep:?} has no valid port"));
    }
    Ok(format!("{}:{n}", host.to_ascii_lowercase()))
}

/// The source group with only the members left, and the gone endpoints as the
/// group names them. Refuses an entry that is empty, unknown or repeated, a
/// group that names one endpoint twice, and members left that are not a
/// majority of the group or fewer than its threshold (never below 2).
pub fn split_gone(src: &VaultConfig, gone: &[String]) -> Result<(VaultConfig, Vec<String>), String> {
    let mut all: Vec<(String, String)> = Vec::with_capacity(src.endpoints.len());
    for ep in &src.endpoints {
        let n = norm_endpoint(ep)?;
        if all.iter().any(|(a, _)| *a == n) {
            return Err(format!("vaultkey: the source group names {n} twice"));
        }
        all.push((n, ep.clone()));
    }
    let mut gone_norm: Vec<String> = Vec::with_capacity(gone.len());
    let mut gone_named: Vec<String> = Vec::with_capacity(gone.len());
    for g in gone {
        if g.trim().is_empty() {
            return Err("vaultkey: source_gone holds an empty entry".into());
        }
        let n = norm_endpoint(g)?;
        let Some((_, orig)) = all.iter().find(|(a, _)| *a == n) else {
            return Err(format!(
                "vaultkey: source_gone names {g}, which is not a member of the source group"
            ));
        };
        if gone_norm.contains(&n) {
            return Err(format!("vaultkey: source_gone names {n} twice"));
        }
        gone_norm.push(n);
        gone_named.push(orig.clone());
    }
    if gone_named.is_empty() {
        return Err("vaultkey: source_gone is empty".into());
    }
    let mut left = src.clone();
    left.endpoints = all
        .iter()
        .filter(|(n, _)| !gone_norm.contains(n))
        .map(|(_, orig)| orig.clone())
        .collect();
    if 2 * left.endpoints.len() <= src.endpoints.len() {
        return Err(format!(
            "vaultkey: {} of {} members left is not a majority of the source group",
            left.endpoints.len(),
            src.endpoints.len()
        ));
    }
    let need = gone_threshold(src);
    if left.endpoints.len() < need {
        return Err(format!(
            "vaultkey: {} members left, the group needs {need}",
            left.endpoints.len()
        ));
    }
    Ok((left, gone_named))
}

/// The number of members that must be left: the group's own threshold, never
/// below 2.
fn gone_threshold(src: &VaultConfig) -> usize {
    src.threshold().max(2)
}

/// The target must be another group: none of its endpoints may be one of the
/// source group's, gone members included. Checked before anything is dialled.
fn refuse_shared_endpoints(src: &VaultConfig, dst: &VaultConfig) -> Result<(), String> {
    let mut src_n = Vec::with_capacity(src.endpoints.len());
    for ep in &src.endpoints {
        src_n.push(norm_endpoint(ep)?);
    }
    for ep in &dst.endpoints {
        let n = norm_endpoint(ep)?;
        if src_n.contains(&n) {
            return Err(format!(
                "vaultkey: with members gone the target must be another group; {ep} is in the source group"
            ));
        }
    }
    Ok(())
}

/// How a gone member answered `GetKeyInfo`: `true` means it has nothing.
#[derive(Debug, PartialEq)]
enum GoneAnswer {
    Unreachable(String),
    NotFound,
    Stops(String),
}

impl GoneAnswer {
    fn counts_as_empty(&self) -> bool {
        matches!(self, GoneAnswer::Unreachable(_) | GoneAnswer::NotFound)
    }
    fn describe(&self) -> String {
        match self {
            GoneAnswer::Unreachable(e) => format!("unreachable: {e}"),
            GoneAnswer::NotFound => "not found".into(),
            GoneAnswer::Stops(e) => e.clone(),
        }
    }
}

/// Judge a gone member's answer to `GetKeyInfo`: a transport or attestation
/// failure (`fetch` is `Err`) is unreachable; an attested "key not found" is
/// nothing; anything else (the key, a tombstone, another error, an HTTP error,
/// an echo from an old build, an undecodable body) stops the move.
fn judge_gone(fetch: Result<(u16, Vec<u8>), String>, request: &[u8]) -> GoneAnswer {
    let (status, body) = match fetch {
        Err(e) => return GoneAnswer::Unreachable(e),
        Ok(r) => r,
    };
    if !(200..300).contains(&status) {
        return GoneAnswer::Stops(format!("answered HTTP {status}"));
    }
    if body.trim_ascii() == request {
        return GoneAnswer::Stops("answered as a vault build without key info".into());
    }
    let vr: VaultResponse = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return GoneAnswer::Stops(format!("answered something undecodable: {e}")),
    };
    match vr.error {
        None => GoneAnswer::Stops("holds the key".into()),
        Some(m) if m == "key not found" => GoneAnswer::NotFound,
        Some(m) if m.starts_with("key deleted") => GoneAnswer::Stops(format!("key deleted: {m}")),
        Some(m) => GoneAnswer::Stops(format!("answered: {m}")),
    }
}

/// Ask one gone member, once, whether it holds `handle`.
fn ask_gone(
    endpoint: &str,
    handle: &str,
    root_store: &RootCertStore,
    policy: &RaTlsPolicy,
) -> GoneAnswer {
    let req = match serde_json::to_vec(&VaultRequest::GetKeyInfo { handle: handle.into() }) {
        Ok(b) => b,
        Err(e) => return GoneAnswer::Stops(format!("marshal request: {e}")),
    };
    let url = format!("https://{endpoint}/data");
    let fetch = https_fetch("POST", &url, &[], Some(&req), root_store, Some(policy))
        .map(|r| (r.status, r.body));
    judge_gone(fetch, &req)
}

/// [`plan_renewal`] for a renewal whose source group has members gone: the
/// policy and the key's shape are read from the members left (`left`, from
/// [`split_gone`]) and carried to a target outside the source group. Every
/// check runs before the target is asked to create anything.
#[allow(clippy::too_many_arguments)]
pub fn plan_gone_move(
    src: &VaultConfig,
    left: &VaultConfig,
    gone: &[String],
    dst: &VaultConfig,
    old_handle: &str,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<Renewal, String> {
    let need = gone_threshold(src);
    if left.endpoints.len() < need {
        return Err(format!(
            "vaultkey: {} members left, the group needs {need}",
            left.endpoints.len()
        ));
    }
    refuse_shared_endpoints(src, dst)?;
    enclave_os_common::enclave_log_info!(
        "vaultkey: moving {} off a group with members gone: gone {:?}, left {:?}",
        old_handle,
        gone,
        left.endpoints
    );
    let Some(target) = constellation_identity(dst, code_hash, app_id)? else {
        return Err("vaultkey: the target vaults have no identity call; a move off a group with members gone needs it".into());
    };
    let Some(source) = constellation_identity(left, code_hash, app_id)? else {
        return Err("vaultkey: the source vaults left have no identity call; a move off a group with members gone needs it".into());
    };
    if source.members.len() < need {
        return Err(format!(
            "vaultkey: {} distinct members left, the group needs {need}",
            source.members.len()
        ));
    }
    if let Some(m) = target.members.iter().find(|m| source.members.contains(m)) {
        return Err(format!(
            "vaultkey: with members gone the target must be another group; member {m} is in both"
        ));
    }
    if source.billing_id != target.billing_id {
        return Err("vaultkey: the source and target are under different billing; keys do not cross".into());
    }
    // The gone members are dialled under the source group's own trust (its CA
    // roots and vault build), as every other source read.
    let root_store = root_store_from_der(src.ca_roots_der.iter().cloned())
        .map_err(|e| format!("vaultkey: bad CA roots: {e}"))?;
    let policy = build_ratls_policy(src, code_hash, app_id)?;
    for ep in gone {
        let answer = ask_gone(ep, old_handle, &root_store, &policy);
        enclave_os_common::enclave_log_info!(
            "vaultkey: gone member {} asked about {}: {} (counts as empty: {})",
            ep,
            old_handle,
            answer.describe(),
            answer.counts_as_empty()
        );
        if !answer.counts_as_empty() {
            return Err(format!(
                "vaultkey: {ep} was named gone but {}; the move is stopped",
                answer.describe()
            ));
        }
    }
    let (policy, version) = read_current_policy(left, old_handle, code_hash, app_id)?;
    let (key_type, exportable) = read_key_shape(left, old_handle, code_hash, app_id)?;
    Ok(Renewal {
        predecessor: Some(old_handle.to_string()),
        policy: Some(policy),
        policy_version: Some(version),
        source_billing_id: Some(source.billing_id),
        carried_exportable: Some(exportable),
        carried_key_type: Some(key_type),
        narrow: false,
    })
}

#[derive(Deserialize)]
struct KeyMaterialResp {
    material: Vec<u8>,
}

#[derive(Deserialize)]
struct KeyCreatedResp {
    #[allow(dead_code)]
    handle: String,
}

// ===========================================================================
//  Public API — create (first load) and resolve (later loads)
// ===========================================================================

/// Discover the active constellation from the directory and build a candidate
/// [`VaultConfig`] (random pick of K vaults). No key operations — the caller
/// then [`resolve`]s an existing key against it or, if none exists yet,
/// [`create`]s one. Used on first load (no sealed selection) and on upgrade
/// (the sealed selection is unreadable under the new MRENCLAVE).
pub fn discover(mgmt_url: &str, environment: &str) -> Result<VaultConfig, String> {
    let (con, vaults) = fetch_directory(mgmt_url, environment)?;
    let mrenclave = parse_mrenclave(&con.mrenclave)?;
    let threshold = con.threshold.unwrap_or(2).max(2);

    let mut endpoints: Vec<String> = vaults
        .iter()
        .map(|v| format!("{}:{}", v.host, v.port))
        .collect();
    endpoints.truncate(MAX_SHARE_VAULTS);
    if endpoints.len() < threshold {
        return Err(format!(
            "vaultkey: only {} vaults available, need threshold {}",
            endpoints.len(),
            threshold
        ));
    }

    let ca_roots_der: Vec<Vec<u8>> = con.ca_roots.iter().filter_map(|h| hex_decode(h)).collect();
    if ca_roots_der.is_empty() {
        return Err("vaultkey: directory returned no CA roots (cannot trust vault leaves)".into());
    }

    Ok(VaultConfig {
        endpoints,
        threshold,
        mrenclave,
        // An empty attestation server in the directory is refused, as for a
        // grant (VaultConfig above), never passed on as a blank URL.
        attestation_servers: enclave_os_common::attestation_servers::named_servers(std::vec![
            con.attestation_server.clone(),
        ])
        .map_err(|_| String::from("vaultkey: directory returned no attestation server"))?,
        ca_roots_der,
        oidc_issuer: con.oidc_issuer.clone(),
        acceptable_tcb_statuses: con.acceptable_tcb_statuses.clone(),
        insights_digest: None,
    })
}

/// Resolve the KEK from the constellation, CREATING it on first boot with the
/// platform-minted `grant` (which carries the owner-authored policy). Mirrors the
/// container `vaultkey.ResolveOrProvision`:
///   - a quorum of same-generation shares → reconstruct + return;
///   - any policy denial → fail CLOSED (the upgrade gate; never create, which
///     would split generations and corrupt the key);
///   - uniformly absent → generate a KEK, Shamir-split, `CreateKey` one share per
///     vault with the grant, return once ≥k acked;
///   - a partial/unreachable set → error (never create, could split generations).
///
/// `material`, when given, is the KEK a create splits instead of generating
/// one: a renewal re-creates the current KEK under the next handle, because a
/// vault key's lifetime is fixed at creation. It is ignored when the handle
/// already exists; the caller compares what comes back. The returned
/// [`KeyOrigin`] says which of the two happened.
pub fn resolve_or_provision(
    cfg: &VaultConfig,
    handle: &str,
    grant: &str,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
    material: Option<&[u8; KEK_SIZE]>,
    renewal: Option<&Renewal>,
) -> Result<([u8; KEK_SIZE], KeyOrigin), String> {
    if cfg.endpoints.is_empty() {
        return Err("vaultkey: sealed config has no vault endpoints".into());
    }
    let threshold = cfg.threshold();
    if threshold > cfg.endpoints.len() {
        return Err(format!(
            "vaultkey: threshold {} exceeds {} endpoints",
            threshold,
            cfg.endpoints.len()
        ));
    }
    let root_store = root_store_from_der(cfg.ca_roots_der.iter().cloned())
        .map_err(|e| format!("vaultkey: bad CA roots: {e}"))?;
    let policy = build_ratls_policy(cfg, code_hash, app_id)?;

    // ---- Phase 1: try to collect existing shares ------------------------
    let mut by_gen: Vec<(String, Vec<Share>)> = Vec::new();
    let mut not_found = 0usize;
    let mut denied = 0usize;
    let mut last_err: Option<String> = None;

    for ep in &cfg.endpoints {
        match call_vault(
            ep,
            &VaultRequest::ExportKey {
                handle: handle.into(),
            },
            &root_store,
            &policy,
        ) {
            Ok(material) => match decode_share(&material) {
                Ok((gen, share)) => push_share(&mut by_gen, gen, share),
                Err(e) => last_err = Some(format!("undecodable share from {ep}: {e}")),
            },
            Err(e) => {
                let s = e.to_lowercase();
                if s.contains("key not found") {
                    not_found += 1;
                } else if s.contains("policy.principals") {
                    denied += 1;
                } else {
                    last_err = Some(e);
                }
            }
        }
    }

    if let Some(best) = best_group(&by_gen, threshold) {
        return Ok((to_kek(shamir_reconstruct(best)?)?, KeyOrigin::Reconstructed));
    }

    // Fail CLOSED on the gate: the key exists but this measurement isn't
    // authorised. Never fall through to a create (would split generations).
    if denied > 0 {
        return Err(format!(
            "vaultkey: key {handle:?} exists but this measurement is not authorised to \
             reconstruct it ({denied}/{} vaults denied on policy) — the owner must promote \
             this version first",
            cfg.endpoints.len()
        ));
    }

    // First boot requires a clean slate: every vault must agree the handle is
    // absent. A partial set (shares below quorum, or an unreachable vault) is not
    // a first boot — creating a fresh generation could split the key.
    if not_found != cfg.endpoints.len() {
        return Err(format!(
            "vaultkey: cannot reconstruct {handle:?} (no share group meets threshold \
             {threshold}) and not every vault reports the handle absent; last error: {last_err:?}"
        ));
    }
    if grant.is_empty() {
        return Err(format!(
            "vaultkey: handle {handle:?} does not exist and no key-creation grant was supplied \
             (the platform must mint one at deploy)"
        ));
    }

    // ---- Phase 2: first boot — split the KEK + create the key -----------
    // A fresh KEK, or on a renewal the given material, under a fresh
    // generation tag either way.
    let fresh = new_generation(material, threshold, cfg.endpoints.len())?;
    let (kek, generation, shares) = (fresh.kek, fresh.generation, fresh.shares);
    let mut acks = 0usize;
    for (i, ep) in cfg.endpoints.iter().enumerate() {
        let payload = encode_share(&generation, &shares[i]);
        // One retry: transient dial failures are common right after a vault
        // restart. The payload is identical, so a retry never splits generations.
        for _ in 0..2 {
            match call_vault(
                ep,
                &VaultRequest::CreateKey {
                    handle: handle.into(),
                    material_b64: b64url_nopad_encode(&payload),
                    grant: grant.into(),
                    predecessor: renewal.and_then(|r| r.predecessor.clone()),
                    policy: renewal.and_then(|r| r.policy.clone()),
                    policy_version: renewal.and_then(|r| r.policy_version),
                    source_billing_id: renewal.and_then(|r| r.source_billing_id.clone()),
                    carried_exportable: renewal.and_then(|r| r.carried_exportable),
                    carried_key_type: renewal.and_then(|r| r.carried_key_type.clone()),
                    narrow: renewal.is_some_and(|r| r.narrow),
                },
                &root_store,
                &policy,
            ) {
                Ok(_) => {
                    acks += 1;
                    break;
                }
                Err(e) if e.to_lowercase().contains("already exists") => break,
                Err(_) => {}
            }
        }
    }
    if acks < threshold {
        return Err(format!(
            "vaultkey: only {acks} of {} vaults accepted a share (threshold {threshold}) — \
             refusing to use an unrecoverable KEK",
            cfg.endpoints.len()
        ));
    }
    Ok((kek, KeyOrigin::Created))
}

/// Read the Tees measurement set of a key's policy from the
/// constellation. The vault authorises `GetPolicy` by principal
/// resolution, so the running TEE can read its OWN credential's
/// policy — this is how a cluster node learns the admissible peer
/// measurement set from the policy instead of from configuration.
/// Returns the UNION over reachable vaults (mid-update the vaults may
/// briefly differ; the union opens an upgrade window as soon as any
/// vault carries the new measurement) and requires at least one vault
/// to answer.
pub fn read_policy_measurements(
    cfg: &VaultConfig,
    handle: &str,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<Vec<enclave_os_common::quote::TeeMeasurement>, String> {
    let root_store = root_store_from_der(cfg.ca_roots_der.iter().cloned())
        .map_err(|e| format!("vaultkey: bad CA roots: {e}"))?;
    let policy = build_ratls_policy(cfg, code_hash, app_id)?;
    let mut set: Vec<enclave_os_common::quote::TeeMeasurement> = Vec::new();
    let mut answered = 0usize;
    let mut last_err: Option<String> = None;
    for ep in &cfg.endpoints {
        let body = match serde_json::to_vec(&VaultRequest::GetPolicy { handle: handle.into() }) {
            Ok(b) => b,
            Err(e) => return Err(format!("marshal GetPolicy: {e}")),
        };
        let url = format!("https://{ep}/data");
        let resp = match https_fetch("POST", &url, &[], Some(&body), &root_store, Some(&policy)) {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let vr: VaultResponse = match serde_json::from_slice(&resp.body) {
            Ok(v) => v,
            Err(e) => {
                last_err = Some(format!("decode GetPolicy response: {e}"));
                continue;
            }
        };
        if let Some(msg) = vr.error {
            last_err = Some(msg);
            continue;
        }
        let Some(p) = vr.policy else {
            last_err = Some("vault: GetPolicy returned no policy".into());
            continue;
        };
        answered += 1;
        collect_measurements(&p.policy, &mut set);
    }
    if answered == 0 {
        return Err(format!(
            "vaultkey: no vault answered GetPolicy for {handle:?}: {last_err:?}"
        ));
    }
    Ok(set)
}

/// Whether a person may export `handle` (OID 6.2). From every member of
/// `cfg`, over the app's attested connection: the key's policy with its
/// version (GetPolicy), and its `exportable` attribute (GetKeyInfo). The
/// members that answer must return the SAME policy, version and attribute,
/// at least the group's threshold must answer, and every enclave the policy
/// lets export must be this app's (`export_rules::key_exportable`).
/// The answer is the attribute AND a person holding `ExportKey`. Anything
/// else is an error, and the caller publishes nothing rather than a guess.
pub fn read_key_exportable(
    cfg: &VaultConfig,
    handle: &str,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<bool, String> {
    read_key_policy(cfg, handle, code_hash, app_id).map(|r| r.exportable)
}

/// The key's policy as the vaults agree on it (see [`read_key_exportable`]):
/// whether a person may export the key, and the policy's TEE profiles'
/// required OIDs, for the insights approval.
pub struct KeyPolicyRead {
    pub exportable: bool,
    pub profiles: Vec<enclave_os_insights::approval::Profile>,
}

/// Read the key's policy once, from every member over the app's attested
/// connection, with the same agreement and threshold rules as
/// [`read_key_exportable`].
pub fn read_key_policy(
    cfg: &VaultConfig,
    handle: &str,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<KeyPolicyRead, String> {
    let app_id_hex = app_id
        .filter(|a| !a.is_empty())
        .map(|a| enclave_os_common::hex::hex_encode(a).to_lowercase())
        .ok_or("vaultkey: no app-id, so the key's enclaves cannot be shown to be this app's")?;
    let root_store = root_store_from_der(cfg.ca_roots_der.iter().cloned())
        .map_err(|e| format!("vaultkey: bad CA roots: {e}"))?;
    let policy = build_ratls_policy(cfg, code_hash, app_id)?;
    let mut seen: Option<(serde_json::Value, u32, bool)> = None;
    let mut answered = 0usize;
    for ep in &cfg.endpoints {
        let Ok(Some(pr)) = call_vault_response(
            ep,
            &VaultRequest::GetPolicy { handle: handle.into() },
            &root_store,
            &policy,
        ) else {
            continue;
        };
        let Ok(Some(ir)) = call_vault_response(
            ep,
            &VaultRequest::GetKeyInfo { handle: handle.into() },
            &root_store,
            &policy,
        ) else {
            continue;
        };
        let (Some(p), Some(info)) = (pr.policy, ir.key_info) else { continue };
        if pr.error.is_some() || ir.error.is_some() {
            continue;
        }
        let here = (p.policy, p.policy_version, info.exportable);
        match &seen {
            None => seen = Some(here),
            Some(s) if *s == here => {}
            Some(_) => {
                return Err(format!("vaultkey: the vaults disagree on the policy of {handle:?}"))
            }
        }
        answered += 1;
    }
    if answered < cfg.threshold.max(1) {
        return Err(format!(
            "vaultkey: only {answered} vault(s) returned the policy of {handle:?}, fewer than the threshold"
        ));
    }
    let (p, _, attribute) = seen.ok_or_else(|| format!("vaultkey: no vault returned the policy of {handle:?}"))?;
    let person = crate::export_rules::key_exportable(&p, &app_id_hex)?;
    Ok(KeyPolicyRead { exportable: attribute && person, profiles: tee_profiles(&p) })
}

/// The TEE profiles of a policy (`principals.tees[].Tee`) with their required
/// OIDs, values lower-cased.
fn tee_profiles(policy: &serde_json::Value) -> Vec<enclave_os_insights::approval::Profile> {
    let tees = policy.pointer("/principals/tees").and_then(|t| t.as_array()).cloned().unwrap_or_default();
    tees.iter()
        .filter_map(|t| t.get("Tee"))
        .map(|tee| enclave_os_insights::approval::Profile {
            required_oids: tee
                .get("required_oids")
                .and_then(|r| r.as_array())
                .map(|rs| {
                    rs.iter()
                        .filter_map(|r| Some((r.get("oid")?.as_str()?.to_string(), r.get("value")?.as_str()?.to_ascii_lowercase())))
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect()
}

/// Before a narrowed renewal: the grant's policy must keep rule 0 (the app
/// reading its own key: `ExportKey` for `AnyTee`, no conditions) and still
/// accept this enclave's own measurement, or the app would lock itself out.
/// The vault checks that the policy narrows the carried one; this checks that
/// it is not narrowed past the app.
pub fn check_narrowed_grant(grant: &str, own_mrenclave: &[u8]) -> Result<(), String> {
    use base64::Engine;
    let payload = grant
        .split('.')
        .nth(1)
        .ok_or("vaultkey: narrow: the grant is not a JWT")?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .map_err(|e| format!("vaultkey: narrow: grant payload: {e}"))?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("vaultkey: narrow: grant payload: {e}"))?;
    let policy = claims
        .get("policy")
        .ok_or("vaultkey: narrow: the grant carries no policy")?;
    crate::export_rules::check_narrowed_policy(policy, own_mrenclave)
}

/// Collect `principals.tees[].Tee.measurements[]` into `set`, TEE-typed
/// and deduplicated: `{"Mrenclave": <hex32>}` (SGX) and
/// `{"Tdx": {"mrtd", "rtmr1", "rtmr2"}}` (48-byte hex each) are both
/// recognised. Unknown shapes are skipped — the pin set only ever
/// narrows admission on top of the vault's own enforcement.
fn collect_measurements(
    policy: &serde_json::Value,
    set: &mut Vec<enclave_os_common::quote::TeeMeasurement>,
) {
    use enclave_os_common::quote::TeeMeasurement;
    let Some(tees) = policy
        .get("principals")
        .and_then(|p| p.get("tees"))
        .and_then(|t| t.as_array())
    else {
        return;
    };
    let hex48 = |v: Option<&serde_json::Value>| -> Option<[u8; 48]> {
        v.and_then(|v| v.as_str())
            .and_then(hex_decode)
            .and_then(|b| <[u8; 48]>::try_from(b).ok())
    };
    for tee in tees {
        let Some(measurements) = tee
            .get("Tee")
            .and_then(|t| t.get("measurements"))
            .and_then(|m| m.as_array())
        else {
            continue;
        };
        for m in measurements {
            let parsed = if let Some(mr) = m
                .get("Mrenclave")
                .and_then(|v| v.as_str())
                .and_then(hex_decode)
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
            {
                Some(TeeMeasurement::Sgx(mr))
            } else if let Some(tdx) = m.get("Tdx") {
                match (
                    hex48(tdx.get("mrtd")),
                    hex48(tdx.get("rtmr1")),
                    hex48(tdx.get("rtmr2")),
                ) {
                    (Some(mrtd), Some(rtmr1), Some(rtmr2)) => {
                        Some(TeeMeasurement::Tdx { mrtd, rtmr1, rtmr2 })
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some(p) = parsed {
                if !set.contains(&p) {
                    set.push(p);
                }
            }
        }
    }
}

fn parse_mrenclave(hex: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode(hex).ok_or("vaultkey: constellation mrenclave is not hex")?;
    if bytes.len() != 32 {
        return Err(format!(
            "vaultkey: constellation mrenclave is {} bytes, want 32",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Build the per-resolution RA-TLS policy: pin the vault MRENCLAVE, bind a fresh
/// challenge nonce, and present this app's mutually-attested client identity.
fn build_ratls_policy(
    cfg: &VaultConfig,
    code_hash: &[u8],
    app_id: Option<&[u8]>,
) -> Result<RaTlsPolicy, String> {
    Ok(RaTlsPolicy {
        tee: TeeType::Sgx,
        mr_enclave: Some(cfg.mrenclave),
        mr_signer: None,
        mr_td: None,
        // Challenge mode: the vault's evidence is bound to this connection's
        // exporter value and a fresh context (RA-TLS v2).
        report_data: ReportDataBinding::ChallengeResponse,
        expected_oids: Vec::new(),
        attestation_servers: cfg.attestation_servers.clone(),
        // Enforce the constellation's acceptable-TCB set on the vault's quote
        // (empty set = legacy no-check, matching an unset constellation).
        acceptable_tcb_statuses: if cfg.acceptable_tcb_statuses.is_empty() {
            None
        } else {
            Some(cfg.acceptable_tcb_statuses.clone())
        },
        // Mutual RA-TLS: present this app's identity (OS signer mints the cert).
        client_identity: Some(ClientCertIdentity {
            code_hash: code_hash.to_vec(),
            app_id: app_id.map(|a| a.to_vec()),
            // Always present on a WASM app's leg: the approved digest, or off.
            insights: Some(
                cfg.insights_digest
                    .unwrap_or_else(|| enclave_os_insights::approval::digest_of(None))
                    .to_vec(),
            ),
        }),
        // The vault is platform infrastructure, not an app dependency.
        dependencies: None,
    })
}

// ===========================================================================
//  Vault RPC (POST /data over mutually-attested RA-TLS)
// ===========================================================================

/// Send one `VaultRequest` and return the exported key material (`ExportKey`) or
/// an empty vec (acked `CreateKey`). A vault `Error` is returned as `Err` so the
/// caller can classify it.
fn call_vault(
    endpoint: &str,
    req: &VaultRequest,
    root_store: &RootCertStore,
    policy: &RaTlsPolicy,
) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(req).map_err(|e| format!("marshal request: {e}"))?;
    let url = format!("https://{endpoint}/data");
    let resp = https_fetch("POST", &url, &[], Some(&body), root_store, Some(policy))?;
    if resp.status < 200 || resp.status >= 300 {
        return Err(format!("vault HTTP {}", resp.status));
    }
    let vr: VaultResponse =
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode response: {e}"))?;
    if let Some(msg) = vr.error {
        return Err(msg);
    }
    if let Some(km) = vr.key_material {
        return Ok(km.material);
    }
    if vr.key_created.is_some() {
        return Ok(Vec::new());
    }
    Err("vault: unexpected response (no KeyMaterial/KeyCreated/Error)".into())
}

// ===========================================================================
//  base64url (no padding) — for CreateKey.material_b64 + the directory
//  quote header (server decodes URL_SAFE_NO_PAD); dependency-free.
// ===========================================================================

fn b64url_nopad_encode(data: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHA[(n & 63) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod creator_tests {
    use super::*;
    use serde_json::json;

    const APP: &str = "0123456789abcdef0123456789abcdef";
    const MR: &str = "aa00000000000000000000000000000000000000000000000000000000000000";

    fn own() -> OwnIdentity {
        OwnIdentity { app_id: APP.into(), measurement: MR.into() }
    }

    fn tee(app: &str, mr: &str) -> Option<serde_json::Value> {
        Some(json!({"kind": "tee", "app_id": app, "tee": "sgx", "measurement": mr,
            "grant_sub": "s", "grant_platform": "privasys-platform"}))
    }

    #[test]
    fn its_own_enclave_on_every_member_passes() {
        let c = vec![tee(APP, MR), tee(APP, MR), tee(APP, MR)];
        assert!(check_own_creator("h", 3, &c, &own()).is_ok());
        // Case does not matter in hex.
        let c = vec![tee(&APP.to_uppercase(), &MR.to_uppercase())];
        assert!(check_own_creator("h", 1, &c, &own()).is_ok());
    }

    #[test]
    fn a_missing_or_short_answer_is_refused() {
        let e = check_own_creator("h", 3, &[tee(APP, MR), tee(APP, MR)], &own()).unwrap_err();
        assert!(e.contains("2 answers for 3 members"), "{e}");
        let e = check_own_creator("h", 2, &[tee(APP, MR), None], &own()).unwrap_err();
        assert!(e.contains("member 1 gave no creator"), "{e}");
        assert!(check_own_creator("h", 0, &[], &own()).is_err());
    }

    #[test]
    fn another_app_or_measurement_is_refused() {
        let other = "ffffffffffffffffffffffffffffffff";
        assert!(check_own_creator("h", 1, &[tee(other, MR)], &own()).unwrap_err().contains("created by app"));
        let mr2 = "bb00000000000000000000000000000000000000000000000000000000000000";
        assert!(check_own_creator("h", 1, &[tee(APP, mr2)], &own()).is_err());
        // Members that disagree.
        assert!(check_own_creator("h", 2, &[tee(APP, MR), tee(APP, mr2)], &own()).unwrap_err().contains("disagree"));
        // A TDX creator never matches an SGX enclave.
        let mut t = tee(APP, MR).unwrap();
        t["tee"] = json!("tdx");
        t["rtmr1"] = json!("00");
        assert!(check_own_creator("h", 1, &[Some(t)], &own()).is_err());
    }

    #[test]
    fn holder_of_key_and_unknown_shapes_are_refused() {
        let hok = json!({"kind": "holder_of_key", "cnf": "x", "grant_sub": "s", "grant_platform": "p"});
        assert!(check_own_creator("h", 1, &[Some(hok)], &own()).unwrap_err().contains("certificate x"));
        let unknown = json!({"kind": "operator", "grant_sub": "s", "grant_platform": "p"});
        assert!(check_own_creator("h", 1, &[Some(unknown)], &own()).is_err());
        let mut extra = tee(APP, MR).unwrap();
        extra["note"] = json!("x");
        assert!(check_own_creator("h", 1, &[Some(extra)], &own()).is_err());
    }

    #[test]
    fn a_group_naming_one_vault_twice_is_refused() {
        let ok = vec!["a.example:443".to_string(), "b.example:443".to_string()];
        assert!(refuse_duplicate_endpoints(&ok).is_ok());
        let dup = vec!["a.example:443".to_string(), " A.Example:443 ".to_string()];
        assert!(refuse_duplicate_endpoints(&dup).unwrap_err().contains("more than once"));
        let other_port = vec!["a.example:443".to_string(), "a.example:444".to_string()];
        assert!(refuse_duplicate_endpoints(&other_port).is_ok());
    }

    #[test]
    fn an_incomplete_own_identity_is_refused() {
        let me = OwnIdentity { app_id: String::new(), measurement: MR.into() };
        assert!(check_own_creator("h", 1, &[tee("", MR)], &me).is_err());
    }

    #[test]
    fn key_info_without_creator_still_decodes() {
        let i: KeyInfoResp = serde_json::from_str(r#"{"key_type":"Aes256","exportable":true}"#).unwrap();
        assert!(i.creator.is_none());
        let i: KeyInfoResp = serde_json::from_str(
            r#"{"key_type":"Aes256","exportable":true,"creator":{"kind":"future"}}"#,
        )
        .unwrap();
        assert!(i.creator.is_some());
    }
}

#[cfg(test)]
mod gone_tests {
    use super::*;

    fn group(eps: &[&str], threshold: usize) -> VaultConfig {
        VaultConfig {
            endpoints: eps.iter().map(|s| s.to_string()).collect(),
            threshold,
            mrenclave: [0u8; 32],
            attestation_servers: vec![],
            ca_roots_der: vec![],
            oidc_issuer: String::new(),
            acceptable_tcb_statuses: vec![],
            insights_digest: None,
        }
    }

    fn err<T>(r: Result<T, String>) -> String {
        match r {
            Err(e) => e,
            Ok(_) => panic!("expected an error"),
        }
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn endpoints_have_one_spelling() {
        assert_eq!(norm_endpoint(" A.Example:0443 ").unwrap(), "a.example:443");
        assert_eq!(norm_endpoint("[2001:DB8::1]:54314").unwrap(), "[2001:db8::1]:54314");
        assert!(norm_endpoint("a.example").is_err());
        assert!(norm_endpoint(":443").is_err());
        assert!(norm_endpoint("a.example:0").is_err());
        assert!(norm_endpoint("a.example:70000").is_err());
        assert!(norm_endpoint("a.example:x").is_err());
        let dup = names(&["a.example:443", "a.example:0443"]);
        assert!(refuse_duplicate_endpoints(&dup).unwrap_err().contains("more than once"));
    }

    #[test]
    fn the_members_left_are_split_off() {
        let g = group(&["lon:1", "par:1", "rbx:1", "mtl:1"], 2);
        let (left, gone) = split_gone(&g, &names(&[" MTL:01 "])).unwrap();
        assert_eq!(left.endpoints, names(&["lon:1", "par:1", "rbx:1"]));
        assert_eq!(gone, names(&["mtl:1"]));
        assert_eq!(left.threshold, 2);
    }

    #[test]
    fn unknown_repeated_or_empty_entries_are_refused() {
        let g = group(&["lon:1", "par:1", "rbx:1", "mtl:1"], 2);
        assert!(err(split_gone(&g, &names(&["ams:1"]))).contains("not a member"));
        assert!(err(split_gone(&g, &names(&["mtl:1", "MTL:1"]))).contains("twice"));
        assert!(err(split_gone(&g, &names(&[" "]))).contains("empty entry"));
        assert!(err(split_gone(&g, &[])).contains("empty"));
        let twice = group(&["lon:1", "LON:1", "par:1"], 2);
        assert!(err(split_gone(&twice, &names(&["par:1"]))).contains("names lon:1 twice"));
    }

    #[test]
    fn the_members_left_must_be_a_majority_and_reach_the_threshold() {
        // 2 of 4 is not a majority.
        let g = group(&["lon:1", "par:1", "rbx:1", "mtl:1"], 2);
        assert!(err(split_gone(&g, &names(&["mtl:1", "par:1"]))).contains("not a majority"));
        // 2 of 3 is, at threshold 2.
        let g3 = group(&["lon:1", "par:1", "mtl:1"], 2);
        assert!(split_gone(&g3, &names(&["mtl:1"])).is_ok());
        // A threshold of 3 needs 3 left.
        let g4 = group(&["lon:1", "par:1", "rbx:1", "mtl:1"], 3);
        assert!(split_gone(&g4, &names(&["mtl:1"])).is_ok());
        let g5 = group(&["a:1", "b:1", "c:1", "d:1", "e:1"], 4);
        assert!(err(split_gone(&g5, &names(&["a:1", "b:1"]))).contains("needs 4"));
        // Never below 2, whatever the group says.
        let g1 = group(&["a:1", "b:1", "c:1"], 1);
        assert_eq!(gone_threshold(&g1), 2);
        let g0 = group(&["a:1", "b:1", "c:1"], 0);
        assert_eq!(gone_threshold(&g0), 2);
    }

    #[test]
    fn the_target_must_be_another_group() {
        let src = group(&["lon:54309", "par:54309", "mtl:54309"], 2);
        let other = group(&["lon:54314", "par:54314", "mtl:54314"], 2);
        assert!(refuse_shared_endpoints(&src, &other).is_ok());
        // A gone member's endpoint counts too.
        let back = group(&["lon:54314", "MTL:54309"], 2);
        assert!(refuse_shared_endpoints(&src, &back).unwrap_err().contains("another group"));
        let same = src.clone();
        assert!(refuse_shared_endpoints(&src, &same).is_err());
    }

    #[test]
    fn only_unreachable_or_not_found_counts_as_empty() {
        let req = br#"{"GetKeyInfo":{"handle":"h"}}"#.to_vec();
        let ans = |r: Result<(u16, Vec<u8>), String>| judge_gone(r, &req);
        assert_eq!(ans(Err("connect refused".into())), GoneAnswer::Unreachable("connect refused".into()));
        assert_eq!(ans(Ok((200, br#"{"Error":"key not found"}"#.to_vec()))), GoneAnswer::NotFound);
        for (status, body) in [
            (200u16, r#"{"KeyInfo":{"key_type":"Aes256","exportable":true}}"#),
            (200, r#"{"Error":"key deleted at 1 (x); successor y; the handle is reusable after 2"}"#),
            (200, r#"{"Error":"access denied"}"#),
            (200, r#"{"Error":"key not found (soon)"}"#),
            (200, "not json"),
            (500, r#"{"Error":"key not found"}"#),
        ] {
            let a = ans(Ok((status, body.as_bytes().to_vec())));
            assert!(!a.counts_as_empty(), "{status} {body}: {a:?}");
        }
        // An old build that echoes the request does not count as empty.
        assert!(!ans(Ok((200, req.clone()))).counts_as_empty());
    }
}

#[cfg(test)]
mod renewal_tests {
    use super::*;

    #[test]
    fn implicit_billing_id_matches_the_vault_vectors() {
        // enclave-os-vault/testdata/v2_vectors.json, billing_id_implicit_v0
        assert_eq!(
            implicit_billing_id("https://privasys.id", "privasys-platform-test"),
            "496a3f7c36ae5521bce1a4b3fb0cbea4e5e255e564cecd378947d1a5bc9b62c6"
        );
    }

    #[test]
    fn create_key_omits_renewal_fields_when_absent() {
        let req = VaultRequest::CreateKey {
            handle: "h".into(),
            material_b64: "AA".into(),
            grant: "g".into(),
            predecessor: None,
            policy: None,
            policy_version: None,
            source_billing_id: None,
            carried_exportable: None,
            carried_key_type: None,
        };
        let s = serde_json::to_string(&req).unwrap();
        assert_eq!(s, r#"{"CreateKey":{"handle":"h","material_b64":"AA","grant":"g"}}"#);
        assert_eq!(serde_json::to_string(&VaultRequest::GetVaultIdentity).unwrap(), r#""GetVaultIdentity""#);
    }
}

