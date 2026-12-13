// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Anchor keys: a version and a hash one app's enclave advances by
//! compare-and-set, kept whole on every member of a group.
//!
//! A member starts every run unsynced (the flag lives in memory, so a member
//! restored from an older copy of its data starts unsynced too). While
//! unsynced it answers no read. It becomes synced when it creates the anchor
//! (at its genesis), or when the anchor's enclave
//! advances it from its exact state, or brings it up to a quorum's state
//! with a sync that never moves it backwards. The client counts only synced
//! members toward a read quorum.

use super::*;
use crate::anchor_state::{advance, sync, Advance, AnchorState, Sync};
use std::collections::BTreeSet;
use std::sync::Mutex;

static SYNCED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn is_synced(handle: &str) -> bool {
    SYNCED.lock().map(|s| s.contains(handle)).unwrap_or(false)
}

pub(crate) fn mark_synced(handle: &str) {
    if let Ok(mut s) = SYNCED.lock() {
        s.insert(handle.to_string());
    }
}

fn state(s: AnchorState) -> VaultResponse {
    VaultResponse::AnchorState { version: s.version, hash_b64: URL_SAFE_NO_PAD.encode(s.hash) }
}

fn refused(code: &str, s: AnchorState) -> VaultResponse {
    VaultResponse::AnchorRefused {
        code: code.to_string(),
        version: s.version,
        hash_b64: URL_SAFE_NO_PAD.encode(s.hash),
    }
}

fn hash32(b64: &str, what: &str) -> Result<[u8; 32], VaultResponse> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| VaultResponse::Error(format!("{what}: bad base64: {e}")))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| VaultResponse::Error(format!("{what}: a hash is 32 bytes, not {}", bytes.len())))
}

fn load(handle: &str, op: Operation, ctx: &RequestContext) -> Result<(KeyRecord, AnchorState), VaultResponse> {
    let record = require_op(handle, op, KeyType::Anchor, ctx)?;
    let s = AnchorState::decode(&record.material).map_err(VaultResponse::Error)?;
    Ok((record, s))
}

fn store(record: &mut KeyRecord, s: AnchorState, op: &str, ctx: &RequestContext) -> Result<(), VaultResponse> {
    record.material = s.encode();
    audit_and_save(record, op, &caller_str(ctx), AuditDecision::Allowed, &format!("version {}", s.version))
}

pub(crate) fn handle_read(handle: &str, ctx: &RequestContext) -> VaultResponse {
    let (_, s) = match load(handle, Operation::ReadAnchor, ctx) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !is_synced(handle) {
        return refused("anchor_unsynced", s);
    }
    state(s)
}

pub(crate) fn handle_advance(
    handle: &str,
    from: u64,
    prev_b64: &str,
    next_b64: &str,
    ctx: &RequestContext,
) -> VaultResponse {
    let (prev, next) = match (hash32(prev_b64, "prev_hash"), hash32(next_b64, "next_hash")) {
        (Ok(p), Ok(n)) => (p, n),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let (mut record, s) = match load(handle, Operation::AdvanceAnchor, ctx) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match advance(s, from, &prev, &next) {
        // Only an advance from the exact stored state makes this member
        // synced: it proves the writer's view and this copy agree.
        Advance::Advanced(n) => match store(&mut record, n, "AdvanceAnchor", ctx) {
            Ok(()) => {
                mark_synced(handle);
                state(n)
            }
            Err(e) => e,
        },
        Advance::AlreadyThere(n) => state(n),
        Advance::Mismatch(cur) => refused("anchor_mismatch", cur),
    }
}

pub(crate) fn handle_sync(handle: &str, version: u64, hash_b64: &str, ctx: &RequestContext) -> VaultResponse {
    let hash = match hash32(hash_b64, "hash") {
        Ok(h) => h,
        Err(e) => return e,
    };
    let (mut record, s) = match load(handle, Operation::SyncAnchor, ctx) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match sync(s, AnchorState { version, hash }) {
        Sync::Accepted(n) => {
            if n != s {
                if let Err(e) = store(&mut record, n, "SyncAnchor", ctx) {
                    return e;
                }
            }
            mark_synced(handle);
            state(n)
        }
        Sync::Conflict(cur) => refused("anchor_conflict", cur),
        Sync::Stale(cur) => refused("anchor_stale_sync", cur),
    }
}
