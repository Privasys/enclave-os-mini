// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! App registry — loading, introspection, and routing of WASM components.
//!
//! Each loaded app is a compiled wasmtime [`Component`] with metadata
//! extracted from its WIT exports.  The registry maps app names to their
//! components and provides typed function dispatch.
//!
//! ## App lifecycle
//!
//! 1. **Load**: WASM component bytes → compile → introspect exports →
//!    register in the routing table.
//! 2. **Call**: Look up app by name → instantiate (or reuse) → find
//!    exported function → marshal params → invoke → marshal results.
//! 3. **Unload**: Remove from registry (freeing compiled code).
//!
//! ## WIT-based routing
//!
//! The Component Model organises exports by *interface*.  A component
//! declaring:
//!
//! ```wit
//! package my-org:my-app;
//! world my-app {
//!     export process: func(input: string) -> string;
//!     export my-api: interface {
//!         transform: func(data: list<u8>) -> list<u8>;
//!     }
//! }
//! ```
//!
//! will expose these callable paths:
//! - `process` (root-level export)
//! - `my-api/transform` (interface-scoped export)
//!
//! Clients address them via [`WasmCall::function`] using either the bare
//! name or the `interface/function` qualified name.
//!
//! [`Component`]: wasmtime::component::Component
//! [`WasmCall::function`]: crate::protocol::WasmCall::function

use std::collections::{BTreeMap, BTreeSet};
use std::string::String;
use std::vec::Vec;

use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use wasmtime::component::{Component, Func, Val};
use wasmtime::Store;

use crate::engine::WasmEngine;
use crate::protocol::{
    AppPermissions, ExportedFunc, FunctionPermission, FunctionPolicy, PriceRule, WasmParam,
    WasmResult, WasmValue,
};
use crate::wasi::AppContext;
use enclave_os_common::types::AEAD_KEY_SIZE;

/// Host-KV table holding each vault-backed app's wrapped `encryption_key`.
/// The value is AES-256-GCM(encryption_key, KEK), so it is safe at rest on the
/// untrusted host; only an enclave that can reconstruct the KEK can unwrap it.
const VAULTWRAP_TABLE: &[u8] = b"vaultwrap";

/// Reserved key inside an app's own `app:<name>` DEK-encrypted KV table that
/// mirrors the configure-then-freeze marker. The sealed `AppMeta` copy of
/// `config_complete` is MRENCLAVE-bound and dies with the old runtime on an
/// enclave upgrade, while a vault-backed app's KV (and everything the owner
/// configured into it) survives — this mirror lets `load_app` restore the
/// configured state alongside the data. The value is the configuration hash
/// in force when the owner configured (empty when the app declares none), so
/// a changed policy still re-freezes. Reads are self-guarding: only the
/// surviving DEK decrypts the marker; a fresh generated key finds nothing.
/// Apps address their KV with arbitrary keys, so the name is namespaced to
/// make a collision practically impossible.
const CONFIGURED_MARKER_KEY: &[u8] = b"__privasys.config_complete.v1";

/// The runtime's own KV table for an app: encrypted under the app's DEK like
/// the app's data, but a different table from the guest's `app:<name>`. The
/// guest's KV and filesystem are bound to `app:<name>` (wasi AppContext) and
/// can name no other table, so nothing here is visible to, or writable by, the
/// app's own code. Every guest table starts with "app:", this one with "rt:".
pub(crate) fn runtime_table(app_name: &str) -> String {
    format!("rt:{}", app_name)
}

/// The key, in the runtime table, of the app's lasting direct-TLS branch (from
/// which enclave-os-direct derives the ACME account key).
const ACME_BRANCH_KEY: &[u8] = b"acme.direct_branch.v1";

/// What the stored branch decides, separated from the KV so it can be tested.
/// A stored value of the wrong length is refused rather than replaced: only
/// a host that tampered with the store can produce one.
fn decide_branch(stored: Option<Vec<u8>>, derived: [u8; 32]) -> Result<([u8; 32], bool), String> {
    match stored {
        Some(v) => {
            let b: [u8; 32] = v
                .as_slice()
                .try_into()
                .map_err(|_| "direct: the stored ACME branch is malformed".to_string())?;
            Ok((b, false))
        }
        None => Ok((derived, true)),
    }
}

/// The app's lasting ACME account branch. Stored once, in the runtime table
/// under the DEK, so it rides every renewal, rotation and move with the DEK
/// (rotations re-wrap the same DEK), and an adopter's CAA accounturi pin
/// holds. When none is stored (the first load, or the first load with this
/// rule for an existing app), the branch derived from today's KEK is stored,
/// so the account in use now becomes the lasting one. A lost DEK finds
/// nothing (the KV keys are HMACs under the DEK) and starts a new account,
/// along with the app's data. A value that does not decrypt is a host that
/// tampered with the store: the load fails rather than replace the account.
fn lasting_direct_branch(
    dek: &[u8; AEAD_KEY_SIZE],
    app_name: &str,
    derived: [u8; 32],
) -> Result<[u8; 32], String> {
    let table = runtime_table(app_name);
    let store = enclave_os_kvstore::SealedKvStore::from_master_key_with_table(*dek, table.as_bytes());
    let stored = store
        .get(ACME_BRANCH_KEY)
        .map_err(|e| format!("direct: read the stored ACME branch: {e}"))?;
    let (branch, store_it) = decide_branch(stored, derived)?;
    if store_it {
        store
            .put(ACME_BRANCH_KEY, &branch)
            .map_err(|e| format!("direct: store the ACME branch: {e}"))?;
    }
    Ok(branch)
}

/// Write the configured marker into the app's DEK-encrypted KV (best-effort:
/// the sealed AppMeta remains the primary record for same-MRENCLAVE restarts).
fn write_configured_marker(
    dek: [u8; AEAD_KEY_SIZE],
    app_name: &str,
    configuration_hash: Option<[u8; 32]>,
) {
    let table = format!("app:{}", app_name);
    let store =
        enclave_os_kvstore::SealedKvStore::from_master_key_with_table(dek, table.as_bytes());
    let value: &[u8] = match configuration_hash.as_ref() {
        Some(h) => h.as_slice(),
        None => &[],
    };
    // Best-effort by design (and this crate has no logging channel): a failed
    // mirror write only degrades upgrade survival — same-MRENCLAVE restarts
    // still restore from the sealed AppMeta, and the owner can re-configure.
    let _ = store.put(CONFIGURED_MARKER_KEY, value);
}

/// True when the app's DEK-encrypted KV carries a configured marker matching
/// the current configuration hash — i.e. the data this app was configured
/// with is present and readable under `dek`, and the policy is unchanged.
fn read_configured_marker(
    dek: [u8; AEAD_KEY_SIZE],
    app_name: &str,
    configuration_hash: Option<[u8; 32]>,
) -> bool {
    let table = format!("app:{}", app_name);
    let store =
        enclave_os_kvstore::SealedKvStore::from_master_key_with_table(dek, table.as_bytes());
    match store.get(CONFIGURED_MARKER_KEY) {
        Ok(Some(recorded)) => {
            let expected: &[u8] = match configuration_hash.as_ref() {
                Some(h) => h.as_slice(),
                None => &[],
            };
            recorded == expected
        }
        _ => false,
    }
}

/// Instructs `load_app` to vault-back an app's `encryption_key`. The platform
/// authors the owner-bound policy and delivers it as a key-creation grant; the
/// enclave discovers the constellation from the directory (`mgmt_url`), then on
/// first boot CREATES the key with the grant + reconstructs the KEK over its Tee
/// cert. No secret location comes over the wire — only the opt-in, the directory
/// location, and the grant.
pub struct VaultBacking {
    /// Management-service base URL (the directory `GET /api/v1/vaults`).
    pub mgmt_url: String,
    /// Platform environment for the directory query (`dev` / `prod`).
    pub environment: String,
    /// Vault key handle, derived by the caller from the app id
    /// (`apps.privasys.org/<app-id>/storage-kek/v1`).
    pub handle: String,
    /// Platform-minted key-creation grant (JWT), presented to create the key on
    /// first boot. Empty once the key exists.
    pub grant: String,
    /// The enclave's sealed selection from a prior load (`AppMeta.vault_config`),
    /// or `None` on first load (then the directory is consulted).
    pub sealed: Option<crate::vaultkey::VaultConfig>,
}

/// Resolve a vault-backed app's `encryption_key` (the KV DEK): reconstruct the
/// KEK from the constellation (creating the key on first ever load), then unwrap
/// the host-persistent wrapped DEK blob, or — when no blob exists yet — generate
/// (or take BYOK), wrap it under the KEK, and persist the blob.
///
/// Returns `(dek, key_source, selection)`. The DEK never changes here; only how
/// it is protected does — which is what lets the data survive an enclave upgrade
/// and makes KEK rotation a cheap re-wrap. The returned `selection` is sealed
/// into `AppMeta` by the caller.
fn resolve_vault_backed_key(
    vb: &VaultBacking,
    app_name: &str,
    code_hash: &[u8; 32],
    app_id: Option<[u8; 16]>,
    byok: Option<[u8; AEAD_KEY_SIZE]>,
) -> Result<([u8; AEAD_KEY_SIZE], String, crate::vaultkey::VaultConfig, [u8; 32]), String> {
    use crate::kek_material::{may_generate_dek, unwrap_dek, wrap_dek};
    use crate::vaultkey;
    use enclave_os_common::ocall;

    let app_id_slice = app_id.as_ref().map(|a| a.as_slice());

    // The selection: the sealed one if we have it, else discovered from the
    // directory (authenticated by a timestamp-bound quote, inside `discover`).
    let cfg = match &vb.sealed {
        Some(c) => c.clone(),
        None => vaultkey::discover(&vb.mgmt_url, &vb.environment)?,
    };

    // Reconstruct the KEK; on first boot resolve_or_provision creates the key with
    // the platform-minted grant. A policy denial is the upgrade gate (fail closed),
    // not a first boot.
    let (kek, origin) =
        vaultkey::resolve_or_provision(&cfg, &vb.handle, &vb.grant, code_hash, app_id_slice, None, None)?;
    // A key created just now protects nothing yet: before it does, the vaults
    // must return it. A failure leaves the key in place, and the next load
    // reconstructs it or fails the same way.
    if origin == crate::kek_material::KeyOrigin::Created {
        vaultkey::read_back(
            &cfg, &vb.handle, code_hash, app_id_slice, &kek, crate::kek_material::ReadBack::Quorum,
        )?;
    }
    // The direct-TLS branch comes from the KEK, the secret the vaults hold,
    // never from the DEK: the DEK is generated afresh whenever the host-side
    // wrapped blob is missing (a new KV directory), so an account derived from
    // it would move with the host's storage, and break an adopter's CAA pin.
    let direct_branch = enclave_os_direct::keys::direct_branch(&kek)?;

    // The blob is keyed by the handle and AAD-bound to it, so it can't be
    // swapped between apps or generations.
    let key_id = vb.handle.as_bytes();

    let (dek, source) = match ocall::kv_store_get(VAULTWRAP_TABLE, key_id)
        .map_err(|e| format!("vaultkey: host kv get: {e}"))?
    {
        Some(blob) => {
            let key_vec = unwrap_dek(&kek, &vb.handle, &blob)?;
            let key: [u8; AEAD_KEY_SIZE] = key_vec
                .as_slice()
                .try_into()
                .map_err(|_| String::from("vaultkey: wrapped encryption_key has wrong length"))?;
            (key, format!("vault:{}", vb.handle))
        }
        None => {
            // No blob here means this load expected a NEW key. One that was
            // already there is adopted only if this app's own enclave created
            // it (a crash between create and blob); anyone else holding a
            // creation grant could have planted it (plans/key-creator-record.md).
            if origin == crate::kek_material::KeyOrigin::Reconstructed {
                vaultkey::confirm_own_creator(&cfg, &vb.handle, code_hash, app_id_slice)?;
            }
            // Data in the app's tables with no wrapped key under this app id
            // on this host was written by another app that had the same name
            // (no DEK of this app ever wrote it). A new app never opens or
            // adopts that table: refuse until it is deleted (wasm_delete),
            // whether this app's key was just created or reconstructed.
            let tables_hold_data = app_kv_has_data(app_name)? || runtime_table_has_data(app_name)?;
            let own_data = match app_id {
                Some(id) => {
                    let has_key = app_id_has_key_blob(&id)?;
                    crate::kek_material::refuse_leftover_tables(app_name, tables_hold_data, has_key)?;
                    tables_hold_data && has_key
                }
                None => app_kv_has_data(app_name)?,
            };
            // A key that already existed with no blob here, while the app's
            // KV holds its own data: a new DEK would orphan that data, so
            // refuse.
            may_generate_dek(origin, own_data, &vb.handle)?;
            let key = match byok {
                Some(k) => k,
                None => {
                    let mut k = [0u8; AEAD_KEY_SIZE];
                    SystemRandom::new()
                        .fill(&mut k)
                        .map_err(|_| String::from("vaultkey: RDRAND failed generating key"))?;
                    k
                }
            };
            let blob = wrap_dek(&kek, &vb.handle, &key)?;
            ocall::kv_store_put(VAULTWRAP_TABLE, key_id, &blob)
                .map_err(|e| format!("vaultkey: host kv put: {e}"))?;
            (key, format!("vault:{}", vb.handle))
        }
    };

    Ok((dek, source, cfg, direct_branch))
}

/// Whether the app's DEK-encrypted KV table holds anything. One key is enough
/// to answer, so the host scan is capped at one entry. The host can lie, but
/// it can delete the data too: this guards against the enclave orphaning
/// data by itself, not against the host.
fn runtime_table_has_data(app_name: &str) -> Result<bool, String> {
    let table = runtime_table(app_name);
    enclave_os_common::ocall::kv_store_scan(table.as_bytes(), &[], &[], 1)
        .map(|entries| !entries.is_empty())
        .map_err(|e| format!("vaultkey: host kv scan of {table}: {e}"))
}

fn app_kv_has_data(app_name: &str) -> Result<bool, String> {
    let table = format!("app:{}", app_name);
    enclave_os_common::ocall::kv_store_scan(table.as_bytes(), &[], &[], 1)
        .map(|entries| !entries.is_empty())
        .map_err(|e| format!("vaultkey: host kv scan of {table}: {e}"))
}

/// The host-KV key range of an app id's wrapped-key blobs: every handle under
/// `apps.privasys.org/<app id hex>/` (the `vaultwrap` table is keyed by the
/// handle, so the range holds every generation of every key of that app).
fn app_id_wrap_range(app_id: &[u8; 16]) -> (Vec<u8>, Vec<u8>) {
    let mut id = String::with_capacity(32);
    for b in app_id {
        use core::fmt::Write;
        let _ = write!(id, "{:02x}", b);
    }
    // '0' is the byte after '/', so [start, end) is exactly the prefix.
    (
        format!("apps.privasys.org/{id}/").into_bytes(),
        format!("apps.privasys.org/{id}0").into_bytes(),
    )
}

/// Whether this host holds any wrapped key of the app id.
fn app_id_has_key_blob(app_id: &[u8; 16]) -> Result<bool, String> {
    let (start, end) = app_id_wrap_range(app_id);
    enclave_os_common::ocall::kv_store_scan(VAULTWRAP_TABLE, &start, &end, 1)
        .map(|entries| !entries.is_empty())
        .map_err(|e| format!("vaultkey: host kv scan of vaultwrap: {e}"))
}

/// Delete every entry of a host-KV range, in pages. Returns how many were
/// deleted, and fails if the range is not empty afterwards (bounded, so a host
/// that keeps answering entries cannot hold the call forever).
fn delete_range(table: &[u8], start: &[u8], end: &[u8]) -> Result<u64, String> {
    const PAGE: u32 = 256;
    const MAX_PAGES: u32 = 65_536;
    let name = String::from_utf8_lossy(table).into_owned();
    let mut deleted = 0u64;
    for _ in 0..MAX_PAGES {
        let page = enclave_os_common::ocall::kv_store_scan(table, start, end, PAGE)
            .map_err(|e| format!("delete: host kv scan of {name}: {e}"))?;
        if page.is_empty() {
            return Ok(deleted);
        }
        for (key, _) in page {
            enclave_os_common::ocall::kv_store_delete(table, &key)
                .map_err(|e| format!("delete: host kv delete in {name}: {e}"))?;
            deleted += 1;
        }
    }
    Err(format!("delete: {name} still holds entries after {MAX_PAGES} pages"))
}

/// Delete an app's data on this host: every entry of its `app:<name>` table
/// and of the runtime's `rt:<name>` table, and every wrapped-key blob under
/// its app id. Returns (table entries, key blobs) deleted, and succeeds only
/// when all three are empty afterwards. The host
/// could delete all of this itself, so this gives the caller no power over the
/// data that the host does not already have.
pub(crate) fn delete_app_storage(app_name: &str, app_id: &[u8; 16]) -> Result<(u64, u64), String> {
    let table = format!("app:{}", app_name);
    let rt = runtime_table(app_name);
    let entries = delete_range(table.as_bytes(), &[], &[])? + delete_range(rt.as_bytes(), &[], &[])?;
    let (start, end) = app_id_wrap_range(app_id);
    let blobs = delete_range(VAULTWRAP_TABLE, &start, &end)?;
    let rt_left = !enclave_os_common::ocall::kv_store_scan(rt.as_bytes(), &[], &[], 1)
        .map_err(|e| format!("delete: host kv scan of {rt}: {e}"))?
        .is_empty();
    if app_kv_has_data(app_name)? || rt_left || app_id_has_key_blob(app_id)? {
        return Err(format!("delete: data of {app_name} is still on the host"));
    }
    Ok((entries, blobs))
}

/// Rotate a vault-backed app's storage KEK: re-wrap the `encryption_key` (the KV
/// DEK) from the OLD key generation to a NEW one.
///
/// This is the WASM analog of the container's LUKS keyslot re-key: the DEK never
/// changes, so the sealed KV (encrypted under the DEK) is untouched — only the
/// KEK that protects the host-side wrapped DEK blob advances. The old KEK is
/// reconstructed by EXPORT from `old_cfg` (it exists, so no grant is needed);
/// the new KEK is reconstructed by CREATE on `new_cfg` with the owner-minted
/// `new_grant`. Same-constellation generation rotation passes the same config
/// twice; the graceful cross-constellation migration passes the TARGET
/// constellation as `new_cfg`. The freshly wrapped blob is stored under the new
/// handle (AAD-bound to it) and the old blob is retired. The vault retires the
/// old KEK generation separately (owner-proxied), after which the old blob is
/// permanently un-unwrappable.
///
/// `renew` re-creates the SAME KEK under `new_handle` instead of a fresh one:
/// a vault key expires 90 days after creation and cannot be extended, so a
/// renewal is how an app outlives it with no owner present. The new handle
/// is created with the old KEK as its material and must reconstruct to it
/// (compared in constant time), the direct-TLS branch does not move, and the
/// old blob is KEPT: the old handle still holds the same KEK until it expires,
/// so a load that still names it keeps working. A retried renewal finds the
/// new handle already created; it holds the same KEK, so the retry completes.
#[allow(clippy::too_many_arguments)]
fn rotate_vault_backed_key(
    old_cfg: &crate::vaultkey::VaultConfig,
    new_cfg: &crate::vaultkey::VaultConfig,
    old_handle: &str,
    new_handle: &str,
    new_grant: &str,
    code_hash: &[u8; 32],
    app_id: Option<[u8; 16]>,
    renew: bool,
    source_oidc: Option<&(String, String)>,
    source_gone: &[String],
    narrow: bool,
) -> Result<([u8; 32], bool), String> {
    use crate::kek_material::{check_renewed, rewrap_dek};
    use crate::vaultkey;
    use enclave_os_common::ocall;

    let app_id_slice = app_id.as_ref().map(|a| a.as_slice());

    // A source group with members gone for good (vaultkey::plan_gone_move): a
    // renewal only, never a rotation, and everything is checked and the
    // policy read from the members left before the old KEK is opened or
    // anything is created. Without it, every source member is read as before.
    let gone_plan = if source_gone.is_empty() {
        None
    } else {
        if !renew {
            return Err(
                "rotate: source_gone is accepted only by a renewal that moves the key to another group"
                    .into(),
            );
        }
        let (left, gone) = vaultkey::split_gone(old_cfg, source_gone)?;
        let renewal = vaultkey::plan_gone_move(
            old_cfg,
            &left,
            &gone,
            new_cfg,
            old_handle,
            code_hash,
            app_id_slice,
        )?;
        Some((renewal, left))
    };
    if narrow && gone_plan.is_some() {
        return Err("vaultkey: narrow: a move off gone members is not narrowed".into());
    }
    let read_cfg_owned: vaultkey::VaultConfig = gone_plan.as_ref().map(|(_, left)| left.clone()).unwrap_or_else(|| old_cfg.clone());
    let read_cfg = &read_cfg_owned;
    // A renewal that carries the key to other vaults freezes it on the source
    // first, at the policy it reads now, and checks after its write that the
    // source still holds that policy. An owner's narrowing during the carry
    // applies on the source (it is never refused), and the carry is then
    // discarded and redone from the narrower policy: it is never lost.
    let carrying = renew && read_cfg.endpoints != new_cfg.endpoints;
    let source_before = if carrying {
        let (p, v) = vaultkey::source_policy(read_cfg, old_handle, code_hash, app_id_slice)?;
        if !vaultkey::freeze_for_carry(read_cfg, old_handle, v, code_hash, app_id_slice)? {
            enclave_os_common::enclave_log_info!(
                "vaultkey: {}: the source vaults predate the carry freeze; carrying unfrozen, checked by the re-read",
                old_handle
            );
        }
        Some((p, v))
    } else {
        None
    };
    // Old KEK: the key already exists, so export it (a grant is only needed to
    // CREATE). A policy denial here is the upgrade gate, not a first boot.
    let (old_kek, _) = vaultkey::resolve_or_provision(
        read_cfg, old_handle, "", code_hash, app_id_slice, None, None,
    )?;
    let renewal = match gone_plan {
        Some((renewal, _)) => Some(renewal),
        // Where the new generation's policy comes from (formats §9): copied
        // in place, or read fresh from the source vaults and carried; nothing
        // (the grant's policy) when the target vaults predate step 1.
        None => vaultkey::plan_renewal(
            old_cfg,
            new_cfg,
            old_handle,
            renew,
            source_oidc,
            code_hash,
            app_id_slice,
            narrow.then_some(new_grant),
        )?,
    };
    // New KEK: create the new generation with the platform-minted grant; on a
    // renewal, from the old KEK's material.
    let material = if renew { Some(&old_kek) } else { None };
    let (new_kek, new_origin) = vaultkey::resolve_or_provision(
        new_cfg,
        new_handle,
        new_grant,
        code_hash,
        app_id_slice,
        material,
        renewal.as_ref(),
    )?;
    // A rotation or move expects a NEW key at the new handle: one already there
    // is adopted only if this app's own enclave created it. A renewal needs no
    // such check: check_renewed below proves the key holds the KEK the app
    // already has, which no one else knows.
    if !renew && new_origin == crate::kek_material::KeyOrigin::Reconstructed {
        vaultkey::confirm_own_creator(new_cfg, new_handle, code_hash, app_id_slice)?;
    }
    if renew {
        // Whether this call created the handle or a retry found it, it must
        // hold the KEK the app has now, or the app would lose its data.
        check_renewed(&old_kek, &new_kek, old_handle, new_handle)?;
    }
    if let Some(before) = &source_before {
        let after = vaultkey::source_policy(read_cfg, old_handle, code_hash, app_id_slice);
        if after.as_ref().ok() != Some(before) {
            let refused = vaultkey::discard_carry(new_cfg, new_handle, code_hash, app_id_slice);
            if !refused.is_empty() {
                enclave_os_common::enclave_log_error!(
                    "STALE KEY GENERATION {} on {:?}: the source changed during the carry and these vaults kept it",
                    new_handle,
                    refused
                );
            }
            return Err(format!(
                "vaultkey: {old_handle} changed on its source vaults during the carry; {new_handle} was discarded, carry again to the next generation"
            ));
        }
    }

    // Until here new_kek may only be the copy this enclave split. The vaults
    // must return it, all of them, before the app moves to it and the old
    // generation can go: if not, the app stays on the old handle. After the
    // source check above, because a key that was read can no longer be
    // discarded. Also on a retry that found the handle: it may lack a share.
    vaultkey::read_back(
        new_cfg, new_handle, code_hash, app_id_slice, &new_kek, crate::kek_material::ReadBack::Every,
    )?;

    // The new generation's derived direct-TLS branch. It is used only by an
    // app with no stored branch yet (lasting_direct_branch): the ACME account
    // is the stored one, so a rotation's fresh KEK no longer moves it.
    let direct_branch = enclave_os_direct::keys::direct_branch(&new_kek)?;

    // Move the DEK from the old blob to one for the new handle. On a renewal
    // the KEK is the same, but the AAD is the handle, so the blob still changes.
    let blob = ocall::kv_store_get(VAULTWRAP_TABLE, old_handle.as_bytes())
        .map_err(|e| format!("vaultkey: host kv get: {e}"))?
        .ok_or_else(|| format!("vaultkey: no wrapped key at handle {old_handle}"))?;
    let new_blob = rewrap_dek(&old_kek, old_handle, &new_kek, new_handle, &blob)?;

    // Persist the new blob before anything retires the old one, so a crash
    // mid-rotation never loses the only copy.
    ocall::kv_store_put(VAULTWRAP_TABLE, new_handle.as_bytes(), &new_blob)
        .map_err(|e| format!("vaultkey: host kv put: {e}"))?;

    // A rotation retires the old wrapped blob (best-effort; the vault retires
    // the old KEK generation, which is what actually makes the old blob
    // unrecoverable). A renewal keeps it, see above.
    if !renew {
        let _ = ocall::kv_store_delete(VAULTWRAP_TABLE, old_handle.as_bytes());
    }
    let narrowed = renewal.as_ref().is_some_and(|r| r.narrows());
    Ok((direct_branch, narrowed))
}

/// Owned per-invocation state produced by
/// [`AppRegistry::prepare_call()`]. Holds everything needed to run
/// the wasm function **without** the registry mutex held — this is
/// critical because wasm host functions (e.g.
/// `attestation.set-config-complete`) re-enter the registry to
/// mutate freeze-gate / extension state; holding the registry mutex
/// across `func.call()` would deadlock the single-threaded enclave
/// dispatcher.
pub struct CallPrep {
    pub store: Store<AppContext>,
    pub func: Func,
    pub val_params: Vec<Val>,
    pub result_count: usize,
    pub fuel_before: i64,
}

/// Maximum number of compiled WASM components kept in memory.
///
/// Enclave Page Cache (EPC) is limited, so we cap the number of
/// simultaneously compiled apps and evict the least-recently-used
/// when the limit is reached.  Apps evicted from memory remain
/// persisted in the sealed KV store and are reloaded on demand.
const MAX_LOADED_APPS: usize = 10;

// ---------------------------------------------------------------------------
//  WIT @auth annotation extraction
// ---------------------------------------------------------------------------

/// Parse a single `@auth` annotation value into a policy and optional roles.
///
/// Supported forms (case-insensitive, spaces allowed around `(`, `)` and
/// commas):
///   - `"public"`                   → (Public, [])
///   - `"authenticated"`            → (Authenticated, [])
///   - `"owner"`                    → (Owner, [])
///   - `"role(role-a, role-b)"`     → (Role, ["role-a", "role-b"])
///
/// Anything else, and a `role()` naming no role, is an error that refuses
/// the app's load: it never falls back to a policy the developer did not
/// write.
fn parse_auth_annotation(value: &str) -> Result<(FunctionPolicy, Vec<String>), String> {
    use crate::limits::AuthAnnotation;
    Ok(match crate::limits::parse_auth_annotation(value)? {
        AuthAnnotation::Public => (FunctionPolicy::Public, Vec::new()),
        AuthAnnotation::Authenticated => (FunctionPolicy::Authenticated, Vec::new()),
        AuthAnnotation::Owner => (FunctionPolicy::Owner, Vec::new()),
        AuthAnnotation::Role(roles) => (FunctionPolicy::Role, roles),
    })
}

/// Extract per-function auth policies from docs `auth:*` keys.
///
/// Returns a merged `AppPermissions` if any `auth:` entries are found:
/// - `auth:__default__` → `default_policy` / `default_roles`
/// - `auth:<func-name>` → per-function override in `functions`
/// - OIDC/FIDO2 provider config is taken from the operator-supplied
///   `permissions` (if any).
fn merge_auth_from_docs(
    docs: &BTreeMap<String, String>,
    permissions: Option<AppPermissions>,
) -> Result<Option<AppPermissions>, String> {
    let auth_entries: Vec<(&str, &str)> = docs
        .iter()
        .filter_map(|(k, v)| k.strip_prefix("auth:").map(|name| (name, v.as_str())))
        .collect();

    if auth_entries.is_empty() {
        return Ok(permissions);
    }

    // Start with existing permissions or a fresh default.
    let mut perms = permissions.unwrap_or(AppPermissions {
        version: 1,
        oidc: None,
        fido2: false,
        default_policy: FunctionPolicy::Public,
        default_roles: Vec::new(),
        functions: BTreeMap::new(),
        schema_policy: FunctionPolicy::Public,
        schema_roles: Vec::new(),
        default_price: None,
        egress: None,
    });

    for (name, value) in auth_entries {
        let (policy, roles) = parse_auth_annotation(value)
            .map_err(|e| format!("function '{name}': {e}"))?;
        if name == "__default__" {
            perms.default_policy = policy;
            perms.default_roles = roles;
        } else {
            perms.functions.insert(
                name.to_string(),
                FunctionPermission {
                    policy,
                    roles,
                    price: None,
                },
            );
        }
    }

    Ok(Some(perms))
}

/// Read the `egress` docs entry (the WIT `@egress` annotation: a JSON list of
/// allowlist entries, see `enclave_os_common::egress_policy`). Absent: `None`,
/// the app may connect anywhere. A malformed entry refuses the load rather
/// than silently running unrestricted.
fn egress_from_docs(
    docs: Option<&BTreeMap<String, String>>,
) -> Result<Option<Vec<String>>, String> {
    match docs.and_then(|d| d.get("egress")) {
        None => Ok(None),
        Some(raw) => serde_json::from_str::<Vec<String>>(raw)
            .map(Some)
            .map_err(|e| format!("invalid @egress declaration: {e}")),
    }
}

/// Fold the `@egress` allowlist into the permissions, so it is part of the
/// configuration hash (OID 5.2). An app that declares one but has no
/// permissions block gets a public one, which grants exactly what having none
/// does.
fn merge_egress(
    egress: Option<Vec<String>>,
    permissions: Option<AppPermissions>,
) -> Option<AppPermissions> {
    let Some(egress) = egress else {
        return permissions;
    };
    let mut perms = permissions.unwrap_or(AppPermissions {
        version: 1,
        oidc: None,
        fido2: false,
        default_policy: FunctionPolicy::Public,
        default_roles: Vec::new(),
        functions: BTreeMap::new(),
        schema_policy: FunctionPolicy::Public,
        schema_roles: Vec::new(),
        default_price: None,
        egress: None,
    });
    perms.egress = Some(egress);
    Some(perms)
}

/// Merge `price:<func>` / `price:__default__` docs entries (the WIT `@price`
/// annotation, JSON [`PriceRule`] values) into the permissions. Mirrors
/// [`merge_auth_from_docs`] and runs after it, so per-function entries merge
/// onto any auth-created `FunctionPermission`. A price on an app with no
/// permissions block at all is ignored (a priced caller-mode call requires
/// an authenticated caller, which requires an auth configuration).
fn merge_price_from_docs(
    docs: &BTreeMap<String, String>,
    permissions: Option<AppPermissions>,
) -> Option<AppPermissions> {
    let entries: Vec<(&str, &str)> = docs
        .iter()
        .filter_map(|(k, v)| k.strip_prefix("price:").map(|name| (name, v.as_str())))
        .collect();
    if entries.is_empty() {
        return permissions;
    }
    let mut perms = permissions?;
    for (name, raw) in entries {
        let rule: PriceRule = match serde_json::from_str(raw) {
            Ok(r) => r,
            Err(_) => continue, // malformed annotation → unpriced, never mis-priced
        };
        if name == "__default__" {
            perms.default_price = Some(rule);
        } else if let Some(fp) = perms.functions.get_mut(name) {
            fp.price = Some(rule);
        } else {
            perms.functions.insert(
                name.to_string(),
                FunctionPermission {
                    policy: perms.default_policy.clone(),
                    roles: perms.default_roles.clone(),
                    price: Some(rule),
                },
            );
        }
    }
    Some(perms)
}

// ---------------------------------------------------------------------------
//  Persisted app metadata
// ---------------------------------------------------------------------------

/// Serialisable metadata for a WASM app persisted in the sealed KV store.
///
/// This is compact enough to keep in memory for *all* known apps,
/// even when the compiled component is evicted to save EPC.
#[derive(Clone, Serialize, Deserialize)]
pub struct AppMeta {
    pub name: String,
    pub hostname: String,
    pub code_hash: [u8; 32],
    pub encryption_key: [u8; AEAD_KEY_SIZE],
    pub key_source: String,
    pub permissions: Option<AppPermissions>,
    pub configuration_hash: Option<[u8; 32]>,
    pub max_fuel: u64,
    /// Full WIT type schema generated at load time.
    ///
    /// `None` for apps persisted before schema support was added —
    /// a fresh schema is generated when the app is next lazy-loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<crate::protocol::AppSchema>,
    /// App-defined attestation extensions installed at runtime via the
    /// SDK `set-attestation-extension(arc_suffix, value)` call. Each
    /// entry is embedded in the per-app RA-TLS leaf certificate as a
    /// non-critical extension under OID
    /// `1.3.6.1.4.1.65230.5.4.{arc_suffix}`. Persisted so the
    /// extensions survive enclave restarts; the cert is replayed
    /// before traffic is unblocked.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<u32, Vec<u8>>,
    /// Optional configure-only function name. When `Some(fn_name)`,
    /// only `wasm_call` invocations targeting `fn_name` are allowed
    /// until the app calls `set-config-complete`. Persisted so that
    /// after every enclave restart the app re-enters the frozen
    /// state and must be reconfigured before serving traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_api_function: Option<String>,
    /// Per-app owners team. Platform OIDC `sub` claims authorised to
    /// invoke exports decorated with the `Owner` auth policy
    /// (typically the `@config-api` configure entrypoint). Persisted
    /// so the freeze-gate stays callable by the right principals
    /// across restarts without consulting the platform.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    /// Platform-assigned app identity (apps.id, raw 16-byte UUID). Stamped at
    /// OID 4.1 on the per-app leaf so a vault key can be bound to THIS app
    /// (MR_APP). `None` for apps loaded before app-id support (and for app-less
    /// callers), which keeps the MR_ENCLAVE behaviour. See the MR_APP / promote-step-up design.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<[u8; 16]>,
    /// Whether a person may export this app's vault key (OID 6.2), as read
    /// from the key's policy over the attested connection when the key was
    /// opened or rotated. `None`: not vault-backed, or the read failed, and
    /// nothing is published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_exportable: Option<bool>,
    /// Vault-backed apps (Part 2): the enclave's sealed *selection* — which
    /// constellation vaults hold this app's KEK shares, plus the pins needed to
    /// reconstruct from them. Sensitive (it names the vaults), so it rides only
    /// inside this MRENCLAVE-sealed metadata, never on the host or the wire. The
    /// wrapped DEK blob lives host-side (`vaultwrap`); the KEK lives in the
    /// vaults. `None` for non-vault-backed apps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_config: Option<crate::vaultkey::VaultConfig>,
    /// Vault-backed apps (Part 2): the handle of the app's CURRENT key
    /// generation (`apps.privasys.org/<app-id>/storage-kek/v<N>`). Sealed so a
    /// key rotation that advances the generation survives an enclave restart: a
    /// same-MRENCLAVE replay reads the DEK straight from this sealed metadata,
    /// while a fresh load (upgrade) takes the live handle from the platform.
    /// `None` for non-vault-backed apps (and apps sealed before rotation support,
    /// which keeps the derived-`v1` behaviour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_handle: Option<String>,
    /// Vault-backed apps: the app's lasting direct-TLS branch, from which the
    /// runtime derives the app's ACME account key. Stored once in the runtime
    /// table under the DEK (lasting_direct_branch; first derived from the KEK
    /// in use then), so renewals, rotations and moves keep the same account,
    /// which is what lets an adopter's CAA record pin it. Sealed so a
    /// same-MRENCLAVE replay needs no KV read; a fresh load reads it again.
    /// `None` for other apps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_branch: Option<[u8; 32]>,
    /// Whether the app has completed its initial configuration. Persisted so the
    /// freeze gate is NOT re-armed on a restart whose KV survived (a
    /// same-MRENCLAVE replay, or a vault-backed KV recovered after an
    /// upgrade+promote): the app already holds its secrets in its KV, so
    /// re-supplying them is unnecessary. When the KV is genuinely lost (a
    /// non-vault-backed app whose MRENCLAVE changed), there is no persisted
    /// AppMeta at all, so the app reloads fresh and re-arms — the correct
    /// behaviour. Defaults false for apps sealed before this field existed.
    #[serde(default)]
    pub config_complete: bool,
    /// Attested cross-enclave dependency set — the canonical OID
    /// `1.3.6.1.4.1.65230.6.1` encoding of the enclaves this app is pinned to.
    /// Owned by the runtime: supplied by the platform via `wasm_load` /
    /// `wasm_set_dependencies`, never writable by the app (unlike the `5.4.{n}`
    /// extensions). Sealed so it survives restarts and stamped on the per-app leaf
    /// so verifiers and the wallet can read what this app depends on. `None` =
    /// no declared dependencies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<Vec<u8>>,
    /// Replay-mode cluster transactions (see `WasmLoad::txn_replay`):
    /// imports verified deterministic at load; replicas re-execute.
    #[serde(default)]
    pub txn_replay: bool,
}

// ---------------------------------------------------------------------------
//  LoadedApp
// ---------------------------------------------------------------------------

/// A compiled WASM app with introspected metadata.
pub struct LoadedApp {
    /// User-chosen name for this app.
    pub name: String,
    /// SNI hostname for this app's dedicated TLS certificate.
    pub hostname: String,
    /// SHA-256 of the original WASM component bytecode.
    pub code_hash: [u8; 32],
    /// Per-app AES-256 encryption key for KV store data.
    ///
    /// Each app gets its own key so that data isolation is
    /// cryptographically enforced.  When the app is unloaded this key
    /// is dropped from memory, making any on-disk data permanently
    /// unrecoverable.
    encryption_key: [u8; AEAD_KEY_SIZE],
    /// How the encryption key was provisioned.
    ///
    /// - `"generated"` — key was generated inside the enclave.
    /// - `"byok:<fingerprint>"` — caller supplied the key;
    ///   `<fingerprint>` is the lowercase hex SHA-256 of the raw key
    ///   bytes so attesters can verify which key is in use.
    pub key_source: String,
    /// Compiled component (cheap to clone — refcounted internally).
    component: Component,
    /// Exported functions discovered from the component's WIT.
    ///
    /// Key: function path (e.g. `"process"` or `"my-api/transform"`).
    /// Value: `(param_count, result_count)`.
    exports: BTreeMap<String, (usize, usize)>,
    /// Optional per-app permission policy.
    pub permissions: Option<AppPermissions>,
    /// SHA-256 hash of the app configuration (auth policy + MCP settings).
    pub configuration_hash: Option<[u8; 32]>,
    /// Maximum fuel budget per `wasm_call` for this app.
    pub max_fuel: u64,
}

impl LoadedApp {
    /// List the exported functions.
    pub fn exported_funcs(&self) -> Vec<ExportedFunc> {
        self.exports
            .iter()
            .map(|(name, &(param_count, result_count))| ExportedFunc {
                name: name.clone(),
                param_count,
                result_count,
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
//  AppRegistry
// ---------------------------------------------------------------------------

/// Registry of WASM apps with LRU-managed compiled components.
///
/// Two-tier architecture:
/// - **`known`**: Metadata for *all* persisted apps. Always in memory.
/// - **`loaded`**: Compiled components for recently-used apps (max
///   [`MAX_LOADED_APPS`]).  Evicted apps stay in `known` and are
///   recompiled on demand from KV-stored bytes.
pub struct AppRegistry {
    engine: WasmEngine,
    /// All known apps (metadata only). Always in memory.
    known: BTreeMap<String, AppMeta>,
    /// Currently compiled apps (LRU-managed).
    loaded: BTreeMap<String, LoadedApp>,
    /// LRU tracking: name → monotonic counter. Higher = more recent.
    lru: BTreeMap<String, u64>,
    /// Monotonic counter incremented on each access.
    lru_counter: u64,
    /// Per-app configure-only function name. Apps not present here
    /// have no freeze gate and accept calls to any export.
    config_api: BTreeMap<String, String>,
    /// Per-app freeze flag. `false` means only the configure function
    /// is callable; `true` means all exports are callable. In-memory
    /// only — always reset to `false` on (re)load when `config_api`
    /// is set.
    configured: BTreeMap<String, bool>,
    /// Per-app host-driven billing freeze (name → reason). Present
    /// means the app is paused for billing (e.g. `credits_exhausted`)
    /// and every export returns an error carrying the reason. Set by
    /// the management-service over the control channel and cleared on
    /// top-up. In-memory only — the feed re-applies it after a restart.
    /// Independent of the `configured` config-gate.
    billing_frozen: BTreeMap<String, String>,
    /// Host-pushed funded sponsor rp_ids (`x-privasys.price`
    /// payer:"sponsor"). `None` = never pushed → no refusal (pre-rollout
    /// compatibility); `Some(set)` → a sponsored call whose rp_id is not
    /// in the set is refused before dispatch. In-memory only — the usage
    /// feed re-asserts it each sweep, like the billing freeze.
    funded_rps: Option<BTreeSet<String>>,
}

impl AppRegistry {
    /// Create a new empty registry backed by the given engine.
    pub fn new(engine: WasmEngine) -> Self {
        Self {
            engine,
            known: BTreeMap::new(),
            loaded: BTreeMap::new(),
            lru: BTreeMap::new(),
            lru_counter: 0,
            config_api: BTreeMap::new(),
            configured: BTreeMap::new(),
            billing_frozen: BTreeMap::new(),
            funded_rps: None,
        }
    }

    /// Load a WASM component from pre-compiled AOT bytes.
    ///
    /// 1. Computes the SHA-256 code hash over the pre-compiled artifact.
    /// 2. Deserializes (no Cranelift — AOT only).
    /// 3. Introspects exports (root functions + interface members).
    /// 4. Registers under `name` with the given `hostname`.
    ///
    /// The `precompiled_bytes` must have been produced by
    /// `Engine::precompile_component()` or `Component::serialize()`
    /// outside the enclave with matching engine settings.
    ///
    /// If `encryption_key` is `Some`, the caller supplies the AES-256 key
    /// (BYOK). Otherwise a random key is generated via RDRAND.
    ///
    /// If `permissions` is `Some`, its SHA-256 hash is computed for OID
    /// attestation and the policy is stored for per-function enforcement.
    ///
    /// Returns an error if `name` is already taken or deserialization fails.
    pub fn load_app(
        &mut self,
        name: &str,
        hostname: &str,
        wasm_bytes: &[u8],
        encryption_key: Option<[u8; AEAD_KEY_SIZE]>,
        permissions: Option<AppPermissions>,
        max_fuel: u64,
        mcp_enabled: bool,
        docs: Option<std::collections::BTreeMap<String, String>>,
        config_api_function: Option<String>,
        owners: Vec<String>,
        app_id: Option<[u8; 16]>,
        vault: Option<VaultBacking>,
        dependencies: Option<Vec<u8>>,
        txn_replay: bool,
    ) -> Result<AppMeta, String> {
        if self.known.contains_key(name) {
            return Err(format!("app '{}' is already loaded", name));
        }

        // ── Code hash ──────────────────────────────────────────────
        let hash = digest::digest(&digest::SHA256, wasm_bytes);
        let mut code_hash = [0u8; 32];
        code_hash.copy_from_slice(hash.as_ref());

        // ── Deserialize (AOT) ──────────────────────────────────────
        let component = self.engine.deserialize(wasm_bytes)?;

        // ── Transaction world (replay mode): load-time import
        //    verification ────────────────────────────────────────────
        // A replay-mode app must be deterministic: HTTPS egress and
        // raw sockets are non-deterministic inputs and are rejected AT
        // LOAD, not at call time — the operator learns immediately,
        // and the measured runtime provably cannot run a replay app
        // that could observe the network. wasi:random and the clocks
        // STAY importable: inside a transaction they serve the shared
        // per-transaction DRBG and the frozen timestamp.
        if txn_replay {
            for (import_name, _) in
                component.component_type().imports(self.engine.engine())
            {
                if import_name.starts_with("privasys:enclave-os/https")
                    || import_name.starts_with("wasi:sockets/")
                {
                    return Err(format!(
                        "replay-mode app imports non-deterministic interface \
                         '{import_name}' — https and sockets are unavailable in \
                         replay transactions"
                    ));
                }
            }
        }

        // ── Trial instantiation ────────────────────────────────────
        // Eagerly verify that the component can be linked against the
        // host SDK (auth, kvstore, egress, etc.).  Without this check
        // a missing import (e.g. auth@0.1.0 on an old binary) would
        // only surface on the first wasm_call, after the management
        // service already reported a successful deployment.
        // The @egress allowlist is read before the trial instantiation:
        // component init code runs there and must already be bound by it.
        // The WIT declaration wins over one in a supplied permissions block.
        let egress = egress_from_docs(docs.as_ref())?
            .or_else(|| permissions.as_ref().and_then(|p| p.egress.clone()));
        {
            // Fund the probe with the app's per-call budget: instantiation
            // runs component init code, which burns real fuel now that
            // consume_fuel is on (a 1-unit store traps instantly with
            // "all fuel consumed").
            let mut probe_store = self
                .engine
                .new_store(name, [0u8; AEAD_KEY_SIZE], max_fuel, egress.clone())?;
            crate::executor::block_on(
                self.engine.linker().instantiate_async(&mut probe_store, &component),
            )
            .map_err(|e| {
                    format!("component failed trial instantiation (linker error): {:#}", e)
                })?;
        }

        // ── Per-app encryption key ─────────────────────────────────
        // Vault-backed apps reconstruct a KEK from the constellation and
        // envelope-wrap the KV `encryption_key` under it (so data survives an
        // enclave upgrade); others keep the BYOK / generated key as before.
        let mut direct_branch = None;
        let mut key_exportable = None;
        let (app_key, key_source, vault_config) = match &vault {
            Some(vb) => {
                let (k, src, cfg, branch) =
                    resolve_vault_backed_key(vb, name, &code_hash, app_id, encryption_key)?;
                // The lasting ACME account: the stored branch, or the one
                // derived from today's KEK, stored now (the first load).
                direct_branch = Some(lasting_direct_branch(&k, name, branch)?);
                key_exportable =
                    crate::vaultkey::read_key_exportable(&cfg, &vb.handle, &code_hash, app_id.as_ref().map(|a| a.as_slice()))
                        .ok();
                (k, src, Some(cfg))
            }
            None => match encryption_key {
                Some(k) => {
                    let fingerprint = {
                        let d = digest::digest(&digest::SHA256, &k);
                        let mut buf = String::with_capacity(64);
                        for b in d.as_ref() {
                            use core::fmt::Write;
                            let _ = write!(buf, "{:02x}", b);
                        }
                        buf
                    };
                    (k, format!("byok:{}", fingerprint), None)
                }
                None => {
                    let rng = SystemRandom::new();
                    let mut k = [0u8; AEAD_KEY_SIZE];
                    rng.fill(&mut k)
                        .map_err(|_| String::from("RDRAND failed generating app encryption key"))?;
                    (k, String::from("generated"), None)
                }
            },
        };
        // ── Introspect exports (full WIT type schema) ──────────────
        // Extract @auth + @price annotations from docs before passing to the
        // schema builder. Price merges after auth so per-function rules land
        // on the auth-created permissions; both are folded into the measured
        // configuration hash below (an attested price).
        let permissions = match docs {
            Some(ref d) => merge_price_from_docs(d, merge_auth_from_docs(d, permissions)?),
            None => permissions,
        };
        let permissions = merge_egress(egress, permissions);
        // Extract @config-api decoration from docs. The WIT-derived
        // decoration is the source of truth; the protocol-level
        // `config_api_function` parameter (sourced from privasys.json
        // or a Dockerfile LABEL) is only honoured as a fallback when
        // the WIT does not declare one. This keeps the freeze gate
        // bound to the measured app code rather than to deploy-time
        // metadata that is not part of the attestation.
        let config_api_function = match docs.as_ref().and_then(|d| d.get("config-api")) {
            Some(name) => Some(name.clone()),
            None => config_api_function,
        };
        let mut schema =
            self.engine
                .discover_exports_typed(name, hostname, &component, Some(wasm_bytes), docs);
        schema.mcp_enabled = mcp_enabled;
        // Publish the attested egress allowlist alongside the prices, so a
        // client reads where this app may connect from the enclave itself.
        schema.egress = permissions.as_ref().and_then(|p| p.egress.clone());
        // Stamp each function's ATTESTED price (from the measured permissions)
        // onto the schema, so clients that fetch the schema from the enclave
        // discover exactly the fee the runtime will charge.
        if let Some(ref perms) = permissions {
            for f in schema.functions.iter_mut() {
                f.price = perms.price_for(&f.name).cloned();
            }
            for iface in schema.interfaces.iter_mut() {
                for f in iface.functions.iter_mut() {
                    f.price = perms.price_for(&f.name).cloned();
                }
            }
        }
        let exports = schema.to_exports_map();

        if exports.is_empty() {
            return Err(format!(
                "app '{}' has no exported functions — is it a valid Component?",
                name,
            ));
        }

        // ── Configuration hash ──────────────────────────────────────
        // Hash of the per-app permissions policy (auth + MCP). When
        // no permissions are declared, this is None and no
        // configuration-hash OID is emitted.
        let configuration_hash = if permissions.is_some() {
            #[derive(Serialize)]
            struct ConfigDigestInput<'a> {
                permissions: Option<&'a AppPermissions>,
            }
            let canonical = serde_json::to_vec(&ConfigDigestInput {
                permissions: permissions.as_ref(),
            })
            .expect("config digest input must be serialisable");
            let h = digest::digest(&digest::SHA256, &canonical);
            let mut out = [0u8; 32];
            out.copy_from_slice(h.as_ref());
            Some(out)
        } else {
            None
        };

        // Validate permissions version
        if let Some(ref p) = permissions {
            if p.version != 1 {
                return Err(format!(
                    "unsupported permissions version: {} (expected 1)",
                    p.version,
                ));
            }
        }

        // ── Configured-state carry-over ─────────────────────────────
        // A redeploy of an already-known app goes through THIS path (wasm_load
        // → load_app), not register_known — so the literal `false` here used to
        // discard the persisted config_complete on every redeploy/reconciler
        // reload, re-freezing an app around secrets it still holds (prod
        // web-search-brave, repeatedly). Carry the flag over, but only when the
        // KV really is the same one the app configured:
        //   - the DEK bytes match (a vault-backed reload reconstructs the SAME
        //     key; a non-vault reload gets a fresh key, so its old data is
        //     unreadable and the freeze is correct), belt-and-braced by
        //     key_source/vault_handle equality;
        //   - the configuration hash is unchanged (a new permissions policy
        //     re-freezes: the owner must confirm configuration under the new
        //     contract).
        let carried_config_complete = self.known.get(name).is_some_and(|prev| {
            prev.config_complete
                && prev.encryption_key == app_key
                && prev.key_source == key_source
                && prev.vault_handle == vault.as_ref().map(|vb| vb.handle.clone())
                && prev.configuration_hash == configuration_hash
        });
        // Enclave-UPGRADE survival: after an MRENCLAVE roll the sealed AppMeta
        // (and with it the flag above) is gone, but a vault-backed app's KV
        // survives — the reconstructed DEK opens the same data. mark_configured
        // mirrors a marker into that per-app encrypted KV; reading it back is
        // self-guarding, since only the surviving DEK can decrypt it (a fresh
        // generated key simply finds nothing). The marker records the
        // configuration hash so a changed policy still re-freezes.
        let config_complete = carried_config_complete
            || (config_api_function.is_some()
                && read_configured_marker(app_key, name, configuration_hash));

        let meta = AppMeta {
            name: name.to_string(),
            hostname: hostname.to_string(),
            code_hash,
            encryption_key: app_key,
            key_source: key_source.clone(),
            permissions: permissions.clone(),
            configuration_hash,
            max_fuel,
            schema: Some(schema),
            extensions: BTreeMap::new(),
            config_api_function: config_api_function.clone(),
            owners,
            app_id,
            vault_config,
            vault_handle: vault.as_ref().map(|vb| vb.handle.clone()),
            key_exportable,
            direct_branch,
            config_complete,
            dependencies,
            txn_replay,
        };
        self.known.insert(name.to_string(), meta.clone());
        // Wire the freeze gate: when a config_api function is declared, the app
        // is frozen until configured — UNLESS its KV already carries a persisted
        // config_complete marker (a same-MRENCLAVE replay, or a vault-recovered
        // KV after an upgrade+promote), in which case the app already holds its
        // secrets and must not be re-frozen.
        if let Some(ref f) = config_api_function {
            self.config_api.insert(name.to_string(), f.clone());
            self.configured.insert(name.to_string(), meta.config_complete);
        }

        self.loaded.insert(
            name.to_string(),
            LoadedApp {
                name: name.to_string(),
                hostname: hostname.to_string(),
                code_hash,
                encryption_key: app_key,
                key_source,
                component,
                exports,
                permissions,
                configuration_hash,
                max_fuel,
            },
        );
        self.touch(name);
        self.evict_if_needed();

        Ok(meta)
    }

    /// Register metadata for a persisted app without compiling it.
    ///
    /// Used during startup to restore app identities from the sealed
    /// KV store.  The component stays uncompiled until the first
    /// `wasm_call` triggers [`ensure_loaded()`](Self::ensure_loaded).
    /// Metadata of a known (registered) app.
    pub fn app_meta(&self, name: &str) -> Option<&AppMeta> {
        self.known.get(name)
    }

    pub fn register_known(&mut self, meta: AppMeta) {
        // Restore the freeze gate from the sealed KV. An app that persisted a
        // config_complete marker keeps its configured state across the restart
        // (its secrets survived in its own KV — vault-backed KVs even survive an
        // enclave upgrade once the owner promotes the new measurement). Only an
        // app that never completed configuration (or whose KV did not survive,
        // in which case there is no AppMeta here at all) re-arms frozen.
        if let Some(ref f) = meta.config_api_function {
            self.config_api.insert(meta.name.clone(), f.clone());
            self.configured.insert(meta.name.clone(), meta.config_complete);
        }
        self.known.insert(meta.name.clone(), meta);
    }

    /// Rotate a vault-backed app's storage KEK to `new_handle`, re-wrapping the
    /// DEK under the new generation and advancing the app's sealed handle.
    ///
    /// Returns the updated [`AppMeta`] so the caller can re-seal it to the KV.
    /// The DEK and the sealed KV are untouched — only the KEK that protects the
    /// host-side wrapped DEK advances (a cheap re-wrap, like the container's LUKS
    /// keyslot re-key). `mgmt_url`/`environment` are only consulted if the app has
    /// no sealed selection to reuse.
    ///
    /// `new_cfg` = None rotates generations on the SAME constellation (today's
    /// KEK rotation). Some(target) is the graceful cross-constellation
    /// migration: the old KEK exports from the sealed selection, the new one
    /// is created on `target`, and the sealed selection advances to `target`
    /// so every later reconstruct goes there.
    ///
    /// `renew` re-creates the same KEK under `new_handle` (see
    /// [`rotate_vault_backed_key`]). A renewal the enclave already completed
    /// (the sealed handle is `new_handle` and its blob is here) answers
    /// success again, so the control plane can retry a renewal whose answer
    /// it lost.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_vault_key(
        &mut self,
        name: &str,
        new_handle: &str,
        new_grant: &str,
        mgmt_url: &str,
        environment: &str,
        new_cfg: Option<crate::vaultkey::VaultConfig>,
        renew: bool,
        source_oidc: Option<(String, String)>,
        source_gone: &[String],
        narrow: bool,
    ) -> Result<(AppMeta, bool), String> {
        let meta = self
            .known
            .get(name)
            .ok_or_else(|| format!("app '{name}' is not known"))?;
        let old_handle = meta
            .vault_handle
            .clone()
            .ok_or_else(|| format!("app '{name}' is not vault-backed (no sealed handle)"))?;
        if old_handle == new_handle {
            if renew {
                let blob = enclave_os_common::ocall::kv_store_get(
                    VAULTWRAP_TABLE,
                    new_handle.as_bytes(),
                )
                .map_err(|e| format!("vaultkey: host kv get: {e}"))?;
                if blob.is_some() {
                    // Already renewed: nothing was narrowed by this call.
                    return Ok((meta.clone(), false));
                }
            }
            return Err(format!(
                "rotate: new handle equals the current handle {new_handle}"
            ));
        }
        if !source_gone.is_empty() && new_cfg.is_none() {
            return Err(
                "rotate: source_gone needs the target group's addressing; a key only moves off a group with members gone"
                    .into(),
            );
        }
        let old_cfg = match &meta.vault_config {
            Some(c) => c.clone(),
            None => crate::vaultkey::discover(mgmt_url, environment)?,
        };
        let target_cfg = new_cfg.clone().unwrap_or_else(|| old_cfg.clone());
        let code_hash = meta.code_hash;
        let app_id = meta.app_id;

        let (direct_branch, narrowed) = rotate_vault_backed_key(
            &old_cfg,
            &target_cfg,
            &old_handle,
            new_handle,
            new_grant,
            &code_hash,
            app_id,
            renew,
            source_oidc.as_ref(),
            source_gone,
            narrow,
        )?;

        // Advance the sealed handle (the DEK is unchanged); on a migration the
        // sealed constellation selection advances with it.
        let exportable_now = crate::vaultkey::read_key_exportable(
            &target_cfg,
            new_handle,
            &code_hash,
            app_id.as_ref().map(|a| a.as_slice()),
        )
        .ok();
        let source = format!("vault:{new_handle}");
        let updated = {
            let m = self.known.get_mut(name).expect("known checked above");
            m.vault_handle = Some(new_handle.to_string());
            m.key_source = source.clone();
            m.key_exportable = exportable_now;
            // The ACME account does not follow the KEK: it is the one stored
            // in the runtime table under the (unchanged) DEK, set at load. A
            // rotation gives a fresh KEK, and with it a fresh derived branch,
            // which must not replace the stored one (an adopter's CAA pin).
            if m.direct_branch.is_none() {
                m.direct_branch = Some(lasting_direct_branch(&m.encryption_key, name, direct_branch)?);
            }
            if new_cfg.is_some() {
                m.vault_config = Some(target_cfg);
            }
            m.clone()
        };
        if let Some(la) = self.loaded.get_mut(name) {
            la.key_source = source;
        }
        Ok((updated, narrowed))
    }

    /// Compile a known-but-unloaded app from its WASM bytes.
    ///
    /// If the app is already compiled, this just refreshes its LRU
    /// position.  Otherwise it deserialises the AOT component, inserts
    /// it into the `loaded` map, and evicts the least-recently-used
    /// app if the cache is full.
    pub fn ensure_loaded(&mut self, name: &str, wasm_bytes: &[u8]) -> Result<(), String> {
        if self.loaded.contains_key(name) {
            self.touch(name);
            return Ok(());
        }

        let meta = self
            .known
            .get(name)
            .ok_or_else(|| format!("unknown app: '{}'", name))?
            .clone();

        let component = self.engine.deserialize(wasm_bytes)?;

        // Prefer building exports from the schema (already in AppMeta)
        // to avoid redundant introspection. Fall back to runtime
        // discovery for apps persisted before schema support.
        let (exports, new_schema) = if let Some(ref s) = meta.schema {
            (s.to_exports_map(), None)
        } else {
            let s = self.engine.discover_exports_typed(
                &meta.name,
                &meta.hostname,
                &component,
                Some(wasm_bytes),
                None,
            );
            let e = s.to_exports_map();
            (e, Some(s))
        };

        // Back-fill schema into the known map for pre-schema apps.
        if let Some(ref s) = new_schema {
            if let Some(km) = self.known.get_mut(name) {
                km.schema = Some(s.clone());
            }
        }

        self.loaded.insert(
            name.to_string(),
            LoadedApp {
                name: meta.name,
                hostname: meta.hostname,
                code_hash: meta.code_hash,
                encryption_key: meta.encryption_key,
                key_source: meta.key_source,
                component,
                exports,
                permissions: meta.permissions,
                configuration_hash: meta.configuration_hash,
                max_fuel: meta.max_fuel,
            },
        );
        self.touch(name);
        self.evict_if_needed();
        Ok(())
    }

    /// Remove an app from both `known` and `loaded` maps.
    ///
    /// Returns the hostname if found.
    pub fn remove_app(&mut self, name: &str) -> Option<String> {
        self.loaded.remove(name);
        self.lru.remove(name);
        self.config_api.remove(name);
        self.configured.remove(name);
        self.billing_frozen.remove(name);
        self.known.remove(name).map(|m| m.hostname)
    }

    /// Whether the app has completed configure-then-freeze, as the runtime sees
    /// it. An app that declared no config function is never frozen, so it
    /// reports true. Exported in the metrics so the control plane can PULL this
    /// state instead of depending on having witnessed the configure call — the
    /// same shape as polling a container's manager.
    pub fn is_configured(&self, name: &str) -> bool {
        if !self.config_api.contains_key(name) {
            return true;
        }
        self.configured.get(name).copied().unwrap_or(false)
    }

    /// Configure-then-freeze state for every known app.
    ///
    /// Snapshotted in one call so a reporter never has to hold this lock and
    /// the metrics lock at the same time.
    pub fn configured_snapshot(&self) -> Vec<(String, bool)> {
        self.known
            .keys()
            .map(|name| (name.clone(), self.is_configured(name)))
            .collect()
    }

    /// Returns `true` when the app is frozen (declared a `config_api`
    /// at load time and has not yet called `set-config-complete`) and
    /// the requested function is NOT the configure function.
    pub fn is_frozen(&self, name: &str, function: &str) -> bool {
        let configured = self.configured.get(name).copied().unwrap_or(true);
        if configured {
            return false;
        }
        match self.config_api.get(name) {
            Some(cfg_fn) => cfg_fn != function,
            None => false,
        }
    }

    /// Flip the freeze flag for `name` to configured. Also persists the marker
    /// on the app's sealed `AppMeta` (returned so the caller writes it to KV) so
    /// a restart whose KV survives does not re-freeze the app, and mirrors it
    /// into the app's own DEK-encrypted KV so a vault-backed app stays
    /// configured across an ENCLAVE UPGRADE too (the sealed AppMeta is
    /// MRENCLAVE-bound and dies with the old runtime; the app's KV does not).
    /// No-op / returns None when the app has no declared `config_api`.
    pub fn mark_configured(&mut self, name: &str) -> Option<AppMeta> {
        if !self.config_api.contains_key(name) {
            return None;
        }
        self.configured.insert(name.to_string(), true);
        let meta = self.known.get_mut(name)?;
        if meta.config_complete {
            return None; // already persisted; nothing to write
        }
        meta.config_complete = true;
        write_configured_marker(meta.encryption_key, name, meta.configuration_hash);
        Some(meta.clone())
    }

    /// The app's declared configure function name, if any. Used to
    /// auto-lift the freeze gate when that function returns successfully
    /// (so apps no longer need to call `set-config-complete`).
    pub fn config_api_function(&self, name: &str) -> Option<&str> {
        self.config_api.get(name).map(|s| s.as_str())
    }

    /// Apply (or lift) the host-driven billing freeze for `name`.
    ///
    /// `Some(reason)` freezes the app (recording the reason);
    /// `None` lifts the freeze. Returns `true` when `name` is a known
    /// app, `false` otherwise (so the caller can report `not_found`).
    /// Independent of the configure-then-freeze gate.
    pub fn set_billing_frozen(&mut self, name: &str, reason: Option<String>) -> bool {
        if !self.known.contains_key(name) {
            return false;
        }
        match reason {
            Some(r) => {
                self.billing_frozen.insert(name.to_string(), r);
            }
            None => {
                self.billing_frozen.remove(name);
            }
        }
        true
    }

    /// Returns the billing-freeze reason for `name` when the app is
    /// host-frozen, or `None` when it is billing-runnable. This is
    /// orthogonal to [`is_frozen`](Self::is_frozen) (the config gate).
    pub fn billing_freeze_reason(&self, name: &str) -> Option<&str> {
        self.billing_frozen.get(name).map(|s| s.as_str())
    }

    /// Replace the host-pushed funded-sponsor set (`x-privasys.price`).
    /// Returns the new set size.
    pub fn set_funded_rps(&mut self, rp_ids: Vec<String>) -> usize {
        let set: BTreeSet<String> = rp_ids.into_iter().collect();
        let n = set.len();
        self.funded_rps = Some(set);
        n
    }

    /// Whether a sponsored call for `rp_id` may proceed. `true` until the
    /// host has pushed a funded set (pre-rollout compatibility); once
    /// pushed, only listed rp_ids are allowed.
    pub fn funded_rp_allowed(&self, rp_id: &str) -> bool {
        match &self.funded_rps {
            None => true,
            Some(set) => set.contains(rp_id),
        }
    }

    /// Resolve the effective API-fee context for a call: the price rule
    /// (per-function or app default; `None` when free) and, for sponsor
    /// mode, the positional index of the request parameter named by
    /// `sponsor_from` (schema-derived; params are positional on the wire).
    pub fn price_context(&self, app: &str, func: &str) -> Option<(PriceRule, Option<usize>)> {
        let meta = self.get_known(app)?;
        let rule = meta.permissions.as_ref()?.price_for(func)?.clone();
        let sponsor_idx = rule.sponsor_from.as_deref().and_then(|field| {
            meta.schema.as_ref().and_then(|s| {
                s.find_function(func)
                    .and_then(|f| f.params.iter().position(|p| p.name == field))
            })
        });
        Some((rule, sponsor_idx))
    }

    /// Install (or replace) an app-defined attestation extension at
    /// `1.3.6.1.4.1.65230.5.4.{arc_suffix}`: arcs from 1, at most
    /// [`crate::extensions::MAX_APP_EXTENSIONS`] per app. Returns the updated
    /// metadata so the caller can re-register the app identity with
    /// the global CertStore. Persistence to KV is the caller's job.
    pub fn set_extension(
        &mut self,
        name: &str,
        arc_suffix: u32,
        value: Vec<u8>,
    ) -> Result<AppMeta, String> {
        let meta = self
            .known
            .get_mut(name)
            .ok_or_else(|| format!("unknown app: '{}'", name))?;
        crate::extensions::check_new_extension(&meta.extensions, arc_suffix)?;
        meta.extensions.insert(arc_suffix, value);
        Ok(meta.clone())
    }

    /// Set (or clear, when `dependencies` is `None`) an app's attested
    /// cross-enclave dependency set (the canonical OID 7.1 encoding). Returns the
    /// updated meta so the caller can persist it and re-register the identity.
    pub fn set_dependencies(&mut self, name: &str, dependencies: Option<Vec<u8>>) -> Option<AppMeta> {
        let meta = self.known.get_mut(name)?;
        meta.dependencies = dependencies;
        Some(meta.clone())
    }

    /// List all known apps with their metadata.
    ///
    /// Apps that are currently compiled in memory have their exports
    /// populated; evicted apps show an empty export list.
    pub fn list_apps(&self) -> Vec<crate::protocol::AppInfo> {
        self.known
            .values()
            .map(|meta| {
                let exports = self
                    .loaded
                    .get(&meta.name)
                    .map(|app| app.exported_funcs())
                    .unwrap_or_default();
                crate::protocol::AppInfo {
                    name: meta.name.clone(),
                    hostname: meta.hostname.clone(),
                    code_hash: enclave_os_common::hex::hex_encode(&meta.code_hash),
                    key_source: meta.key_source.clone(),
                    exports,
                    configuration_hash: meta
                        .configuration_hash
                        .map(|h| enclave_os_common::hex::hex_encode(&h)),
                    max_fuel: meta.max_fuel,
                    loaded: self.loaded.contains_key(&meta.name),
                }
            })
            .collect()
    }

    /// Get the code hash for a known app (for attestation).
    pub fn app_code_hash(&self, name: &str) -> Option<&[u8; 32]> {
        self.known.get(name).map(|m| &m.code_hash)
    }

    /// Get the key-source string for a known app.
    ///
    /// Returns `"generated"` or `"byok:<fingerprint>"`.
    pub fn app_key_source(&self, name: &str) -> Option<&str> {
        self.known.get(name).map(|m| m.key_source.as_str())
    }

    /// Get all known apps' code hashes (sorted by name).
    pub fn all_code_hashes(&self) -> Vec<(&str, &[u8; 32])> {
        self.known
            .iter()
            .map(|(name, meta)| (name.as_str(), &meta.code_hash))
            .collect()
    }

    /// Get all known apps' attestation metadata (sorted by name).
    ///
    /// Returns `(name, code_hash, key_source)` for each known app.
    pub fn all_app_metadata(&self) -> Vec<(&str, &[u8; 32], &str)> {
        self.known
            .iter()
            .map(|(name, meta)| (name.as_str(), &meta.code_hash, meta.key_source.as_str()))
            .collect()
    }

    /// Get the configuration hash for a known app (for OID 5.2 attestation).
    pub fn app_configuration_hash(&self, name: &str) -> Option<&[u8; 32]> {
        self.known
            .get(name)
            .and_then(|m| m.configuration_hash.as_ref())
    }

    /// Get the permissions policy for a known app (for call-time enforcement).
    pub fn app_permissions(&self, name: &str) -> Option<&AppPermissions> {
        self.known.get(name).and_then(|m| m.permissions.as_ref())
    }

    /// Per-app owners team (platform-OIDC `sub` claims). Used to
    /// authorize the `Owner` auth policy on `wasm_call`. Returns an
    /// empty `Vec` for unknown apps or apps with no owners (which
    /// also means the @config-api freeze gate is uncallable).
    pub fn app_owners(&self, name: &str) -> Vec<String> {
        self.known
            .get(name)
            .map(|m| m.owners.clone())
            .unwrap_or_default()
    }

    /// Platform-assigned app identity (apps.id, raw 16 bytes) from the
    /// load payload, or `None` for pre-MR_APP loads. Hex-encoded it is
    /// the OID 4.1 value and the app-id segment of the per-app config
    /// role (`<audience>:app:<hex>:owner|admin`) the configure-authz
    /// gate checks.
    pub fn app_id(&self, name: &str) -> Option<[u8; 16]> {
        self.known.get(name).and_then(|m| m.app_id)
    }

    /// Whether an app is known (persisted) but not necessarily compiled.
    pub fn is_known(&self, name: &str) -> bool {
        self.known.contains_key(name)
    }

    /// Resolve an app reference, defaulting to the single known app when
    /// `supplied` is empty.
    ///
    /// - `supplied` non-empty → returned as-is.
    /// - `supplied` empty and exactly one app is known → that app's name.
    /// - `supplied` empty and zero or more-than-one apps → `Err`.
    ///
    /// Used by the MCP HTTP routes so a generic `/api/v1/mcp/tools` URL
    /// can target a single-app enclave without naming the app explicitly.
    pub fn resolve_app(&self, supplied: &str) -> Result<String, String> {
        if !supplied.is_empty() {
            return Ok(supplied.to_string());
        }
        let names: Vec<&String> = self.known.keys().collect();
        match names.len() {
            0 => Err(String::from("no apps loaded; cannot resolve default app")),
            1 => Ok(names[0].clone()),
            _ => Err(format!(
                "multiple apps loaded ({:?}); specify 'app' explicitly",
                names
            )),
        }
    }

    /// Whether `function` is one of the exports of the loaded app `app`.
    pub fn has_export(&self, app: &str, function: &str) -> bool {
        self.loaded.get(app).map_or(false, |a| a.exports.contains_key(function))
    }

    /// Whether an app is currently compiled in memory.
    pub fn is_loaded(&self, name: &str) -> bool {
        self.loaded.contains_key(name)
    }

    /// The name of the known app whose hostname is `hostname`, compared
    /// case-insensitively.
    pub fn app_name_for_hostname(&self, hostname: &str) -> Option<String> {
        self.known
            .iter()
            .find(|(_, m)| m.hostname.eq_ignore_ascii_case(hostname))
            .map(|(n, _)| n.clone())
    }

    /// Get metadata for a known app.
    pub fn get_known(&self, name: &str) -> Option<&AppMeta> {
        self.known.get(name)
    }

    /// Prepare to call an exported function on a loaded app.
    ///
    /// The app **must** already be in the `loaded` map (call
    /// [`ensure_loaded()`](Self::ensure_loaded) first).  Touches the
    /// LRU counter so the app is less likely to be evicted.
    ///
    /// Returns a [`CallPrep`] containing an instantiated [`Store`]
    /// and resolved [`Func`] ready for invocation. The caller MUST
    /// drop the registry mutex before invoking `prep.func.call(...)` —
    /// wasm host functions registered in [`enclave_sdk`] re-acquire
    /// the registry lock to mutate freeze / extension state, so
    /// holding the lock across wasm execution would deadlock the
    /// enclave's single-threaded dispatcher.
    ///
    /// Returns `Err(WasmResult::Error)` if the app or function is
    /// missing or instantiation fails.
    pub fn prepare_call(
        &mut self,
        app_name: &str,
        function: &str,
        params: &[WasmParam],
        caller_id: Option<String>,
        caller_roles: Vec<String>,
    ) -> Result<CallPrep, WasmResult> {
        self.touch(app_name);

        // The app's runtime-owned attested-dependency set, injected into the
        // per-call context so outbound RA-TLS enforces it fail-closed.
        let pinned_dependencies = self.known.get(app_name).and_then(|m| m.dependencies.clone());
        // Its attested @egress allowlist, bound from store creation onward.
        let egress = self
            .known
            .get(app_name)
            .and_then(|m| m.permissions.as_ref())
            .and_then(|p| p.egress.clone());

        // ── Look up app ────────────────────────────────────────────
        let app = match self.loaded.get(app_name) {
            Some(a) => a,
            None => {
                return Err(WasmResult::Error {
                    message: format!("app '{}' is not loaded", app_name),
                });
            }
        };

        // ── Verify function exists ─────────────────────────────────
        if !app.exports.contains_key(function) {
            return Err(WasmResult::Error {
                message: format!(
                    "app '{}' has no export '{}'. Available: [{}]",
                    app_name,
                    function,
                    app.exports.keys().cloned().collect::<Vec<_>>().join(", "),
                ),
            });
        }

        // ── Instantiate ────────────────────────────────────────────
        let (mut store, instance) = match self.engine.instantiate(
            app_name,
            app.encryption_key,
            app.max_fuel,
            &app.component,
            egress,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                return Err(WasmResult::Error {
                    message: format!("instantiation failed: {:#}", e),
                });
            }
        };

        // Record fuel before execution for delta calculation.
        let fuel_before = store.get_fuel().unwrap_or(0) as i64;

        // ── Inject authenticated caller context ────────────────────
        {
            let ctx = store.data_mut();
            ctx.caller_id = caller_id;
            ctx.caller_roles = caller_roles;
            ctx.pinned_dependencies = pinned_dependencies;
        }

        // ── Resolve the exported function ──────────────────────────
        // Functions can be at the root or under an exported instance.
        let func: Func = if let Some(slash) = function.find('/') {
            // Interface-scoped: "my-api/transform"
            let (iface_name, func_name) = function.split_at(slash);
            let func_name = &func_name[1..]; // skip the '/'

            // Look up the interface instance export, then the function within it.
            let iface_idx = match app.component.get_export_index(None, iface_name) {
                Some(idx) => idx,
                None => {
                    return Err(WasmResult::Error {
                        message: format!(
                            "interface '{}' not found in app '{}'",
                            iface_name, app_name,
                        ),
                    });
                }
            };
            match instance.get_func(&mut store, &iface_idx) {
                Some(_) => {
                    // The index resolved the instance; now get the function within it.
                    // We need to look up the function export under the interface.
                    match app.component.get_export_index(Some(&iface_idx), func_name) {
                        Some(func_idx) => match instance.get_func(&mut store, &func_idx) {
                            Some(f) => f,
                            None => {
                                return Err(WasmResult::Error {
                                    message: format!(
                                        "function '{}' not found in interface '{}' of app '{}'",
                                        func_name, iface_name, app_name,
                                    ),
                                });
                            }
                        },
                        None => {
                            return Err(WasmResult::Error {
                                message: format!(
                                    "function '{}' not found in interface '{}' of app '{}'",
                                    func_name, iface_name, app_name,
                                ),
                            });
                        }
                    }
                }
                None => {
                    // Try the nested lookup approach
                    match app.component.get_export_index(Some(&iface_idx), func_name) {
                        Some(func_idx) => match instance.get_func(&mut store, &func_idx) {
                            Some(f) => f,
                            None => {
                                return Err(WasmResult::Error {
                                    message: format!(
                                        "function '{}' not callable in interface '{}' of app '{}'",
                                        func_name, iface_name, app_name,
                                    ),
                                });
                            }
                        },
                        None => {
                            return Err(WasmResult::Error {
                                message: format!(
                                    "function '{}' not found in interface '{}' of app '{}'",
                                    func_name, iface_name, app_name,
                                ),
                            });
                        }
                    }
                }
            }
        } else {
            // Root-level export: "process"
            match instance.get_func(&mut store, function) {
                Some(f) => f,
                None => {
                    return Err(WasmResult::Error {
                        message: format!(
                            "function '{}' not found at root of app '{}'",
                            function, app_name,
                        ),
                    });
                }
            }
        };

        // ── Marshal parameters ─────────────────────────────────────
        // Sized first: a `bytes` parameter expands to one value per byte.
        let mut budget = crate::limits::ParamBudget::new();
        for p in params {
            if let Err(message) = count_param(p, &mut budget) {
                return Err(WasmResult::Error { message });
            }
        }
        let val_params: Vec<Val> = params.iter().map(param_to_val).collect();

        // ── Determine expected result count ────────────────────────
        // For dynamic dispatch (Func, not TypedFunc) we look up the
        // declared result count from the exports map.
        let result_count = app.exports.get(function).map(|&(_, r)| r).unwrap_or(0);

        // Hand off to the caller; wasm execution must happen with the
        // registry mutex released so host functions can re-enter.
        Ok(CallPrep {
            store,
            func,
            val_params,
            result_count,
            fuel_before,
        })
    }

    // ── LRU helpers ────────────────────────────────────────────────

    /// Mark an app as recently used.
    fn touch(&mut self, name: &str) {
        self.lru_counter += 1;
        self.lru.insert(name.to_string(), self.lru_counter);
    }

    /// Evict the least-recently-used compiled app if over the limit.
    fn evict_if_needed(&mut self) {
        while self.loaded.len() > MAX_LOADED_APPS {
            let oldest = self
                .lru
                .iter()
                .filter(|(name, _)| self.loaded.contains_key(name.as_str()))
                .min_by_key(|(_, &counter)| counter)
                .map(|(name, _)| name.clone());

            if let Some(name) = oldest {
                self.loaded.remove(&name);
                self.lru.remove(&name);
            } else {
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
//  Value conversions: WasmParam ↔ wasmtime::component::Val
// ---------------------------------------------------------------------------

/// Count what `p` expands to against the per-call parameter limits.
fn count_param(p: &WasmParam, budget: &mut crate::limits::ParamBudget) -> Result<(), String> {
    match p {
        WasmParam::Bool(_)
        | WasmParam::S32(_)
        | WasmParam::S64(_)
        | WasmParam::U32(_)
        | WasmParam::U64(_)
        | WasmParam::F32(_)
        | WasmParam::F64(_) => budget.take(1, 0),
        WasmParam::String(s) => budget.take(1, s.len()),
        WasmParam::Enum(name) => budget.take(1, name.len()),
        WasmParam::Bytes(v) => budget.take(v.len().saturating_add(1), v.len()),
        WasmParam::Flags(names) => {
            let bytes = names.iter().fold(0usize, |acc, n| acc.saturating_add(n.len()));
            budget.take(names.len().saturating_add(1), bytes)
        }
        WasmParam::List(items) | WasmParam::Tuple(items) => {
            budget.take(1, 0)?;
            items.iter().try_for_each(|i| count_param(i, budget))
        }
        WasmParam::Record(fields) => {
            budget.take(1, 0)?;
            for (name, v) in fields {
                budget.take(0, name.len())?;
                count_param(v, budget)?;
            }
            Ok(())
        }
        WasmParam::Option(inner) => {
            budget.take(1, 0)?;
            inner.as_deref().map_or(Ok(()), |v| count_param(v, budget))
        }
        WasmParam::Variant(name, payload) => {
            budget.take(1, name.len())?;
            payload.as_deref().map_or(Ok(()), |v| count_param(v, budget))
        }
    }
}

/// Convert a [`WasmParam`] to a wasmtime [`Val`].
fn param_to_val(p: &WasmParam) -> Val {
    match p {
        WasmParam::Bool(v) => Val::Bool(*v),
        WasmParam::S32(v) => Val::S32(*v),
        WasmParam::S64(v) => Val::S64(*v),
        WasmParam::U32(v) => Val::U32(*v),
        WasmParam::U64(v) => Val::U64(*v),
        WasmParam::F32(v) => Val::Float32(*v),
        WasmParam::F64(v) => Val::Float64(*v),
        WasmParam::String(v) => Val::String(v.clone().into()),
        WasmParam::Bytes(v) => {
            // Component model doesn't have a native "bytes" type;
            // map to list<u8>.
            Val::List(v.iter().map(|&b| Val::U8(b)).collect::<Vec<_>>().into())
        }
        WasmParam::List(items) => {
            Val::List(items.iter().map(param_to_val).collect::<Vec<_>>().into())
        }
        WasmParam::Record(fields) => Val::Record(
            fields
                .iter()
                .map(|(n, v)| (n.clone(), param_to_val(v)))
                .collect::<Vec<_>>()
                .into(),
        ),
        WasmParam::Enum(name) => Val::Enum(name.clone()),
        WasmParam::Option(inner) => Val::Option(inner.as_ref().map(|v| Box::new(param_to_val(v)))),
        WasmParam::Variant(name, payload) => Val::Variant(
            name.clone(),
            payload.as_ref().map(|v| Box::new(param_to_val(v))),
        ),
        WasmParam::Tuple(items) => {
            Val::Tuple(items.iter().map(param_to_val).collect::<Vec<_>>().into())
        }
        WasmParam::Flags(names) => Val::Flags(names.clone()),
    }
}

/// Convert a wasmtime [`Val`] to a [`WasmValue`].
pub(crate) fn val_to_wasm_value(v: &Val) -> WasmValue {
    match v {
        Val::Bool(b) => WasmValue::Bool(*b),
        Val::S8(n) => WasmValue::S32(*n as i32),
        Val::U8(n) => WasmValue::U32(*n as u32),
        Val::S16(n) => WasmValue::S32(*n as i32),
        Val::U16(n) => WasmValue::U32(*n as u32),
        Val::S32(n) => WasmValue::S32(*n),
        Val::U32(n) => WasmValue::U32(*n),
        Val::S64(n) => WasmValue::S64(*n),
        Val::U64(n) => WasmValue::U64(*n),
        Val::Float32(v) => WasmValue::F32(*v),
        Val::Float64(v) => WasmValue::F64(*v),
        Val::String(s) => WasmValue::String(s.to_string()),
        Val::List(items) => {
            // Heuristic: if all items are U8, marshal as Bytes.
            let all_u8 = items.iter().all(|v| matches!(v, Val::U8(_)));
            if all_u8 {
                let bytes: Vec<u8> = items
                    .iter()
                    .map(|v| match v {
                        Val::U8(b) => *b,
                        _ => 0,
                    })
                    .collect();
                WasmValue::Bytes(bytes)
            } else {
                WasmValue::List(val_to_json(v))
            }
        }
        Val::Char(c) => WasmValue::String(c.to_string()),
        Val::Record(_) => WasmValue::Record(val_to_json(v)),
        // For other complex types (tuple, variant, enum, option, result,
        // flags, resource) — emit a JSON object describing the value so
        // callers receive structured data instead of a Debug string.
        _ => WasmValue::Record(val_to_json(v)),
    }
}

/// Recursively convert a wasmtime [`Val`] into a [`serde_json::Value`].
///
/// Records become JSON objects keyed by WIT field name; lists become arrays;
/// options become `null` or the inner value; variants become
/// `{"<case>": <payload>}`; enums become their case name as a string;
/// flags become an array of set flag names; tuples become arrays;
/// results become `{"ok": ...}` or `{"err": ...}`.
fn val_to_json(v: &Val) -> serde_json::Value {
    use serde_json::{Map, Number, Value};
    match v {
        Val::Bool(b) => Value::Bool(*b),
        Val::S8(n) => Value::Number((*n as i64).into()),
        Val::U8(n) => Value::Number((*n as u64).into()),
        Val::S16(n) => Value::Number((*n as i64).into()),
        Val::U16(n) => Value::Number((*n as u64).into()),
        Val::S32(n) => Value::Number((*n as i64).into()),
        Val::U32(n) => Value::Number((*n as u64).into()),
        Val::S64(n) => Value::Number((*n).into()),
        Val::U64(n) => Value::Number((*n).into()),
        Val::Float32(f) => Number::from_f64(*f as f64)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Val::Float64(f) => Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Val::String(s) => Value::String(s.to_string()),
        Val::Char(c) => Value::String(c.to_string()),
        Val::List(items) => Value::Array(items.iter().map(val_to_json).collect()),
        Val::Record(fields) => {
            let mut m = Map::new();
            for (name, val) in fields.iter() {
                m.insert(name.clone(), val_to_json(val));
            }
            Value::Object(m)
        }
        Val::Tuple(items) => Value::Array(items.iter().map(val_to_json).collect()),
        Val::Option(inner) => match inner {
            Some(boxed) => val_to_json(boxed.as_ref()),
            None => Value::Null,
        },
        Val::Variant(case, payload) => {
            let mut m = Map::new();
            let payload_val = match payload {
                Some(boxed) => val_to_json(boxed.as_ref()),
                None => Value::Null,
            };
            m.insert(case.clone(), payload_val);
            Value::Object(m)
        }
        Val::Enum(name) => Value::String(name.clone()),
        Val::Flags(names) => Value::Array(names.iter().map(|n| Value::String(n.clone())).collect()),
        Val::Result(r) => {
            let mut m = Map::new();
            match r {
                Ok(opt) => {
                    let v = match opt {
                        Some(boxed) => val_to_json(boxed.as_ref()),
                        None => Value::Null,
                    };
                    m.insert("ok".to_string(), v);
                }
                Err(opt) => {
                    let v = match opt {
                        Some(boxed) => val_to_json(boxed.as_ref()),
                        None => Value::Null,
                    };
                    m.insert("err".to_string(), v);
                }
            }
            Value::Object(m)
        }
        // Resources and any unhandled variants — emit Debug as a string fallback.
        other => Value::String(format!("{:?}", other)),
    }
}

#[cfg(test)]
mod acme_branch_tests {
    use super::{decide_branch, runtime_table};

    #[test]
    fn the_stored_branch_wins_and_is_never_replaced() {
        let stored = [7u8; 32];
        let derived = [9u8; 32];
        assert_eq!(decide_branch(Some(stored.to_vec()), derived).unwrap(), (stored, false));
    }

    #[test]
    fn with_nothing_stored_the_derived_branch_is_stored_once() {
        let derived = [9u8; 32];
        assert_eq!(decide_branch(None, derived).unwrap(), (derived, true));
    }

    #[test]
    fn a_malformed_stored_branch_is_refused_not_replaced() {
        assert!(decide_branch(Some(vec![1u8; 31]), [9u8; 32]).is_err());
        assert!(decide_branch(Some(Vec::new()), [9u8; 32]).is_err());
    }

    /// The guest reaches the KV only through its AppContext, bound to
    /// `app:<name>`. The runtime table must never be that table, whatever the
    /// app is called, including names chosen to look like it.
    #[test]
    fn the_guest_kv_cannot_reach_the_runtime_table() {
        for name in ["demo", "rt:demo", "app:demo", "", ":", "rt", "app", "x/y"] {
            let guest = crate::wasi::guest_table(name);
            for other in ["demo", "rt:demo", "app:demo", "", ":", "rt", "app", "x/y"] {
                assert_ne!(guest, runtime_table(other), "guest {name:?} vs runtime {other:?}");
            }
            assert!(guest.starts_with("app:"));
        }
        assert!(runtime_table("demo").starts_with("rt:"));
    }
}
