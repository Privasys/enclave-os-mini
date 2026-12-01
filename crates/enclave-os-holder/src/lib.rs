// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Holder records and phone approvals for pinned wallet keys (wire formats
//! §6, §7, §13).
//!
//! A holder is a person's wallet, identified by `holder_id`, the hash of the
//! Ed25519 root key derived from their recovery phrase. Its record is a chain
//! of signed statements: a `genesis` naming the root and the first phones,
//! then phones added or removed, and root moves. Every statement proves
//! itself by its signature, so any vault checks a record alone, and anyone may
//! deliver one.
//!
//! A phone approves an operation by signing the binding v2 text (wire formats
//! §5) with its approval key: ECDSA P-256, held in the phone's secure
//! hardware. The vault checks that signature against the key the record pins
//! for that phone ([`HolderRecord::verify_approval`]).
//!
//! When two parties extend the record at once (a stolen phone adds a phone
//! while the owner's other phone removes it), every vault picks the same line
//! by the rules of §7.1 ([`HolderRecord::resolve`]).
//!
//! The crate is pure (no I/O, no clock): the vault stores the record and
//! passes its texts in. Texts are lines joined by `\n`, with no final newline.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::digest::{digest, SHA256};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ED25519};
use serde::{Deserialize, Serialize};

/// First line of every holder statement.
pub const STATEMENT_DOMAIN: &str = "privasys-holder-statement/v1";
const HOLDER_ID_DOMAIN: &[u8] = b"privasys-holder-v1\n";
const DEVICE_ID_DOMAIN: &[u8] = b"privasys-device-v1\n";

/// Phone-signed additions a vault keeps per holder. A record grows by a few
/// statements a year; the bound stops one holder from filling the store.
/// Root (recovery phrase) statements and removals are never counted here, so
/// a full record never stops the owner from removing a phone or recovering.
pub const MAX_STATEMENTS: usize = 512;

/// Statements one phone may sign in a record, of any kind. A stolen phone
/// spends its own quota, never the owner's.
pub const MAX_DEVICE_STATEMENTS: usize = 16;

/// How far back a phone may branch: only from a statement this vault received
/// in the last day. The branch rules settle concurrent changes; a branch from
/// older history would let a phone rewrite settled changes. Root statements
/// may branch from anywhere.
pub const FORK_WINDOW_SECS: u64 = 24 * 3600;

/// How far a new root statement's `issued_at` may be from the receiving
/// vault's trusted time (Wallet's review, 2026-12-01): rule 1 orders root
/// lines by that date, so it must not be chosen freely.
pub const ROOT_SKEW_SECS: u64 = 600;

/// Most phones a genesis may name.
pub const MAX_GENESIS_DEVICES: usize = 16;

/// Most sealed entries a `move_root` may carry.
pub const MAX_SEALED: usize = 64;

/// Longest statement text accepted.
pub const MAX_STATEMENT_BYTES: usize = 64 * 1024;

pub type Result<T> = std::result::Result<T, String>;

// ===========================================================================
//  Identifiers
// ===========================================================================

/// `holder_id` = hex `H("privasys-holder-v1\n" || root_pub)`, with `root_pub`
/// the 32-byte Ed25519 root key the record starts from.
pub fn holder_id(root_pub: &[u8; 32]) -> String {
    hash_hex(&[HOLDER_ID_DOMAIN, root_pub])
}

/// `device_id` = hex `H("privasys-device-v1\n" || approval key)`, with the
/// phone's approval key as a SEC1 uncompressed P-256 point.
pub fn device_id(approval_key_sec1: &[u8]) -> Result<String> {
    check_sec1(approval_key_sec1, "approval key")?;
    Ok(hash_hex(&[DEVICE_ID_DOMAIN, approval_key_sec1]))
}

/// hex SHA-256 of a statement text: what `prev` and `holder_head` name.
pub fn statement_hash(text: &str) -> String {
    hash_hex(&[text.as_bytes()])
}

fn hash_hex(parts: &[&[u8]]) -> String {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    hex(digest(&SHA256, &buf).as_ref())
}

// ===========================================================================
//  Statements
// ===========================================================================

/// A statement as delivered: its text and the signer's signature over the
/// text bytes (b64url, no padding): Ed25519 for `root`, DER ECDSA P-256
/// SHA-256 for a phone.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedStatement {
    pub text: String,
    pub signature: String,
}

/// A phone enrolled in a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// SEC1 uncompressed P-256, hex.
    pub approval_key: String,
    /// SEC1 uncompressed P-256, hex. Never used to sign.
    pub receive_key: String,
    /// The platform's key attestation (b64url), or `-`. Kept, not checked.
    pub attestation: String,
}

/// Who signed a statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signer {
    Root,
    Device(String),
}

/// What a statement does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Genesis {
        root_pub: [u8; 32],
        devices: Vec<(String, Device)>,
    },
    AddDevice {
        device_id: String,
        device: Device,
    },
    RemoveDevice {
        device_id: String,
    },
    MoveRoot {
        new_root_pub: [u8; 32],
        new_root_epoch: u64,
        /// `device_id b64u` lines, kept opaquely.
        sealed: Vec<String>,
    },
}

/// A parsed statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub holder_id: String,
    pub seq: u64,
    /// `None` for a genesis.
    pub prev: Option<String>,
    pub root_epoch: u64,
    pub signer: Signer,
    pub kind: Kind,
    pub issued_at: u64,
}

impl Statement {
    /// Parse a statement text (wire formats §7). Refuses anything that is not
    /// exactly one statement in canonical form.
    pub fn parse(text: &str) -> Result<Statement> {
        if text.len() > MAX_STATEMENT_BYTES {
            return Err("holder statement: too long".into());
        }
        let lines: Vec<&str> = text.split('\n').collect();
        if lines.len() < 9 || lines[0] != STATEMENT_DOMAIN {
            return Err("holder statement: not a privasys-holder-statement/v1 text".into());
        }
        let holder_id = lower_hex64(lines[1], "holder_id")?.to_string();
        let seq = uint(lines[2], "seq")?;
        let prev = match lines[3] {
            "-" => None,
            p => Some(lower_hex64(p, "prev")?.to_string()),
        };
        let kind_name = lines[4];
        let root_epoch = uint(lines[5], "root_epoch")?;
        let signer = match lines[6] {
            "root" => Signer::Root,
            d => Signer::Device(lower_hex64(d, "signer")?.to_string()),
        };
        let issued_at = uint(lines[lines.len() - 1], "issued_at")?;
        let body = &lines[7..lines.len() - 1];
        let kind = match kind_name {
            "genesis" => {
                let [root, count, rest @ ..] = body else {
                    return Err("holder statement: genesis body is short".into());
                };
                let root_pub = ed25519_pub(root)?;
                let n = uint(count, "device count")? as usize;
                if n == 0 || n > MAX_GENESIS_DEVICES || rest.len() != n {
                    return Err(
                        "holder statement: genesis device count does not match its lines".into(),
                    );
                }
                let mut devices = Vec::new();
                for line in rest {
                    let f: Vec<&str> = line.split(' ').collect();
                    let [id, approval, receive, attestation] = f[..] else {
                        return Err(
                            "holder statement: a genesis device line has four fields".into()
                        );
                    };
                    devices.push(device_entry(id, approval, receive, attestation)?);
                }
                Kind::Genesis { root_pub, devices }
            }
            "add_device" => {
                let [id, approval, receive, attestation] = body else {
                    return Err("holder statement: add_device has four body lines".into());
                };
                let (device_id, device) = device_entry(id, approval, receive, attestation)?;
                Kind::AddDevice { device_id, device }
            }
            "remove_device" => {
                let [id] = body else {
                    return Err("holder statement: remove_device has one body line".into());
                };
                Kind::RemoveDevice {
                    device_id: lower_hex64(id, "device_id")?.to_string(),
                }
            }
            "move_root" => {
                let [root, epoch, sealed @ ..] = body else {
                    return Err("holder statement: move_root body is short".into());
                };
                let new_root_pub = ed25519_pub(root)?;
                let new_root_epoch = uint(epoch, "new_root_epoch")?;
                let sealed = match sealed {
                    ["-"] => Vec::new(),
                    [count, entries @ ..] => {
                        let n = uint(count, "sealed count")? as usize;
                        if n == 0 || n > MAX_SEALED || entries.len() != n {
                            return Err(
                                "holder statement: sealed count does not match its lines".into()
                            );
                        }
                        for e in entries {
                            let f: Vec<&str> = e.split(' ').collect();
                            let [id, ct] = f[..] else {
                                return Err("holder statement: a sealed line has two fields".into());
                            };
                            lower_hex64(id, "sealed device_id")?;
                            b64u(ct, "sealed ciphertext")?;
                        }
                        entries.iter().map(|s| s.to_string()).collect()
                    }
                    _ => return Err("holder statement: move_root needs its sealed field".into()),
                };
                Kind::MoveRoot {
                    new_root_pub,
                    new_root_epoch,
                    sealed,
                }
            }
            other => return Err(format!("holder statement: unknown kind {other:?}")),
        };
        Ok(Statement {
            holder_id,
            seq,
            prev,
            root_epoch,
            signer,
            kind,
            issued_at,
        })
    }
}

fn device_entry(
    id: &str,
    approval: &str,
    receive: &str,
    attestation: &str,
) -> Result<(String, Device)> {
    let id = lower_hex64(id, "device_id")?;
    let approval_bytes =
        unhex(approval).ok_or("holder statement: approval key is not lower hex")?;
    let receive_bytes = unhex(receive).ok_or("holder statement: receive key is not lower hex")?;
    if hex(&approval_bytes) != approval || hex(&receive_bytes) != receive {
        return Err("holder statement: keys are lower hex".into());
    }
    if device_id(&approval_bytes)? != id {
        return Err("holder statement: device_id is not the hash of its approval key".into());
    }
    check_sec1(&receive_bytes, "receive key")?;
    if approval_bytes == receive_bytes {
        return Err("holder statement: the receive key must differ from the approval key".into());
    }
    if attestation != "-" {
        b64u(attestation, "attestation")?;
    }
    Ok((
        id.to_string(),
        Device {
            approval_key: approval.to_string(),
            receive_key: receive.to_string(),
            attestation: attestation.to_string(),
        },
    ))
}

// ===========================================================================
//  State along a line
// ===========================================================================

/// A holder's state after a line of statements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderState {
    pub root_pub: [u8; 32],
    pub root_epoch: u64,
    pub devices: BTreeMap<String, Device>,
    /// The sealed entries of the last `move_root`, if any.
    pub sealed: Vec<String>,
    /// Hash of the last statement applied.
    pub head: String,
    pub seq: u64,
    /// Phones removed on this line: never added back on it (the wallet's rule,
    /// 2026-12-01). A phone that returns enrols as a new phone, new key.
    pub removed: BTreeSet<String>,
}

impl HolderState {
    fn from_genesis(st: &Statement, hash: &str) -> Result<HolderState> {
        let Kind::Genesis { root_pub, devices } = &st.kind else {
            return Err("holder record: the first statement is a genesis".into());
        };
        if st.seq != 0 || st.prev.is_some() || st.root_epoch != 0 || st.signer != Signer::Root {
            return Err(
                "holder record: a genesis is seq 0, prev -, root_epoch 0, signed by root".into(),
            );
        }
        if holder_id(root_pub) != st.holder_id {
            return Err("holder record: holder_id is not the hash of the genesis root".into());
        }
        let mut map = BTreeMap::new();
        for (id, d) in devices {
            if map.insert(id.clone(), d.clone()).is_some() {
                return Err("holder record: a genesis names a phone twice".into());
            }
        }
        Ok(HolderState {
            root_pub: *root_pub,
            root_epoch: 0,
            devices: map,
            sealed: Vec::new(),
            head: hash.to_string(),
            seq: 0,
            removed: BTreeSet::new(),
        })
    }

    /// Check that `st` extends this state, and apply it. The signature is
    /// checked separately ([`HolderState::verify_signer`]), against the state
    /// before the statement.
    fn extend(&mut self, st: &Statement, hash: &str) -> Result<()> {
        if st.prev.as_deref() != Some(self.head.as_str()) || st.seq != self.seq + 1 {
            return Err("holder record: the statement does not follow its prev".into());
        }
        if st.root_epoch != self.root_epoch {
            return Err("holder record: the statement names another root epoch".into());
        }
        match &st.kind {
            Kind::Genesis { .. } => return Err("holder record: a genesis comes first only".into()),
            Kind::AddDevice { device_id, device } => {
                if self.devices.contains_key(device_id) {
                    return Err("holder record: the phone is already enrolled".into());
                }
                if self.removed.contains(device_id) {
                    return Err("holder record: a removed phone is never added back; enrol it as a new phone".into());
                }
                self.devices.insert(device_id.clone(), device.clone());
            }
            Kind::RemoveDevice { device_id } => {
                if self.devices.remove(device_id).is_none() {
                    return Err("holder record: the phone is not enrolled".into());
                }
                self.removed.insert(device_id.clone());
            }
            Kind::MoveRoot {
                new_root_pub,
                new_root_epoch,
                sealed,
            } => {
                if st.signer != Signer::Root {
                    return Err("holder record: only the root moves the root".into());
                }
                if *new_root_epoch != self.root_epoch + 1 {
                    return Err("holder record: new_root_epoch is root_epoch + 1".into());
                }
                self.root_pub = *new_root_pub;
                self.root_epoch = *new_root_epoch;
                self.sealed = sealed.clone();
            }
        }
        self.head = hash.to_string();
        self.seq = st.seq;
        Ok(())
    }

    /// Verify a statement's signature against the signer as this state (the
    /// state at its `prev`) knows it.
    fn verify_signer(&self, st: &Statement, text: &str, sig: &str) -> Result<()> {
        match &st.signer {
            Signer::Root => verify_root(&self.root_pub, text, sig),
            Signer::Device(id) => {
                let d = self
                    .devices
                    .get(id)
                    .ok_or("holder record: the signing phone is not enrolled at prev")?;
                verify_device(&d.approval_key, text, sig)
            }
        }
    }
}

/// Verify an Ed25519 root signature (b64url) over `text`.
pub fn verify_root(root_pub: &[u8; 32], text: &str, sig: &str) -> Result<()> {
    let s = b64u(sig, "signature")?;
    UnparsedPublicKey::new(&ED25519, root_pub)
        .verify(text.as_bytes(), &s)
        .map_err(|_| "holder record: the root signature does not verify".to_string())
}

/// Verify a phone's DER ECDSA P-256 SHA-256 signature (b64url) over `text`
/// with its approval key (SEC1 uncompressed, hex).
pub fn verify_device(approval_key_hex: &str, text: &str, sig: &str) -> Result<()> {
    let key = unhex(approval_key_hex).ok_or("holder record: approval key is not hex")?;
    let s = b64u(sig, "signature")?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &key)
        .verify(text.as_bytes(), &s)
        .map_err(|_| "holder record: the phone signature does not verify".to_string())
}

// ===========================================================================
//  The record
// ===========================================================================

/// A statement as a vault keeps it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredStatement {
    pub text: String,
    pub signature: String,
    /// When this vault received it (trusted time, Unix seconds); 0 for a
    /// statement stored before this was kept.
    #[serde(default)]
    pub received_at: u64,
}

/// Every valid statement a vault has received for one holder, in the order
/// received (that order is §7.1's rule 3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HolderRecord {
    pub holder_id: String,
    pub statements: Vec<StoredStatement>,
}

/// The record's winning line (§7.1) and the state at its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Statement hashes from the genesis to the head.
    pub line: Vec<String>,
    pub state: HolderState,
}

impl Resolved {
    pub fn head(&self) -> &str {
        &self.state.head
    }

    /// Whether `hash` is on the winning line.
    pub fn on_line(&self, hash: &str) -> bool {
        self.line.iter().any(|h| h == hash)
    }
}

struct Node {
    st: Statement,
    hash: String,
}

impl HolderRecord {
    pub fn new(holder_id: &str) -> Result<HolderRecord> {
        lower_hex64(holder_id, "holder_id")?;
        Ok(HolderRecord {
            holder_id: holder_id.to_string(),
            statements: Vec::new(),
        })
    }

    /// Add a statement received at `now` (trusted time). `Ok(true)` when
    /// stored, `Ok(false)` when already known. Refused when it is not valid
    /// against the state at its `prev` (which must be known), or names another
    /// holder. A phone-signed statement is also refused when the phone is not
    /// enrolled in this vault's current record (a removal that reached a vault
    /// is final there), when it branches from a statement received more than
    /// [`FORK_WINDOW_SECS`] ago, or when the phone or the record is over its
    /// quota. Root statements are never refused for these reasons, but a root
    /// statement must be dated within [`ROOT_SKEW_SECS`] of `now`: rule 1
    /// orders root lines by their first root statement's `issued_at`, so a
    /// backdated one would beat the owner's earlier root line.
    pub fn apply(&mut self, s: &SignedStatement, now: u64) -> Result<bool> {
        self.apply_at(s, now, false)
    }

    /// [`HolderRecord::apply`] for a whole record delivered to a vault that
    /// holds none of it yet (a key moving to new vaults): its root statements
    /// are history, so their dates are not checked against `now`. The vault
    /// uses this only while the record it holds is empty.
    pub fn apply_history(&mut self, s: &SignedStatement, now: u64) -> Result<bool> {
        self.apply_at(s, now, true)
    }

    fn apply_at(&mut self, s: &SignedStatement, now: u64, history: bool) -> Result<bool> {
        let st = Statement::parse(&s.text)?;
        if st.holder_id != self.holder_id {
            return Err("holder record: the statement names another holder".into());
        }
        let hash = statement_hash(&s.text);
        let nodes = self.nodes()?;
        if nodes.iter().any(|n| n.hash == hash) {
            return Ok(false);
        }
        match &st.prev {
            None => {
                if !nodes.is_empty() {
                    return Err("holder record: the record already has its genesis".into());
                }
                let state = HolderState::from_genesis(&st, &hash)?;
                state.verify_signer(&st, &s.text, &s.signature)?;
            }
            Some(prev) => {
                if nodes.is_empty() {
                    return Err("holder record: send the genesis first".into());
                }
                let mut state = state_at(&nodes, prev)?
                    .ok_or("holder record: unknown prev: send the statements before it")?;
                state.verify_signer(&st, &s.text, &s.signature)?;
                state.extend(&st, &hash)?;
                match &st.signer {
                    Signer::Device(signer) => self.check_phone_statement(&nodes, signer, prev, &st.kind, now)?,
                    Signer::Root if !history && st.issued_at.abs_diff(now) > ROOT_SKEW_SECS => {
                        return Err(format!(
                            "holder record: a root statement must be dated within {ROOT_SKEW_SECS} s of this vault's time"
                        ));
                    }
                    Signer::Root => {}
                }
            }
        }
        self.statements.push(StoredStatement {
            text: s.text.clone(),
            signature: s.signature.clone(),
            received_at: now,
        });
        Ok(true)
    }

    /// The checks on a phone-signed statement beyond its validity at `prev`
    /// (security review 2026-11-30).
    fn check_phone_statement(
        &self,
        nodes: &[Node],
        signer: &str,
        prev: &str,
        kind: &Kind,
        now: u64,
    ) -> Result<()> {
        // Final here: a phone this vault's current record does not enroll
        // signs nothing more, on any line.
        let current = self
            .resolve()?
            .ok_or("holder record: send the genesis first")?;
        if !current.state.devices.contains_key(signer) {
            return Err(
                "holder record: the signing phone is not enrolled in the holder's current record \
                 (a removal that reached this vault is final here)"
                    .into(),
            );
        }
        // A branch starts only from recent history.
        if prev != current.head() {
            let received = self
                .statements
                .iter()
                .find(|s| statement_hash(&s.text) == prev)
                .map(|s| s.received_at)
                .unwrap_or(0);
            if received.saturating_add(FORK_WINDOW_SECS) < now {
                return Err(
                    "holder record: a phone may only branch from a statement this vault received \
                     in the last day: build on the current head"
                        .into(),
                );
            }
        }
        // Quotas: per phone, of any kind; per record, additions only.
        let by_signer = nodes
            .iter()
            .filter(|n| matches!(&n.st.signer, Signer::Device(d) if d == signer))
            .count();
        if by_signer >= MAX_DEVICE_STATEMENTS {
            return Err("holder record: this phone has signed as many statements as it may".into());
        }
        if !matches!(kind, Kind::RemoveDevice { .. }) {
            let additions = nodes
                .iter()
                .filter(|n| {
                    matches!(n.st.signer, Signer::Device(_))
                        && !matches!(n.st.kind, Kind::RemoveDevice { .. })
                })
                .count();
            if additions >= MAX_STATEMENTS {
                return Err("holder record: too many statements for one holder".into());
            }
        }
        Ok(())
    }

    fn nodes(&self) -> Result<Vec<Node>> {
        self.statements
            .iter()
            .map(|s| {
                Ok(Node {
                    st: Statement::parse(&s.text)?,
                    hash: statement_hash(&s.text),
                })
            })
            .collect()
    }

    /// The winning line and the state at its end (§7.1). `None` before a
    /// genesis is known.
    pub fn resolve(&self) -> Result<Option<Resolved>> {
        let nodes = self.nodes()?;
        let Some(genesis) = nodes.iter().position(|n| n.st.prev.is_none()) else {
            return Ok(None);
        };
        // Children of each statement, in the order received.
        let mut children: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, n) in nodes.iter().enumerate() {
            if let Some(p) = &n.st.prev {
                children.entry(p.as_str()).or_default().push(i);
            }
        }
        let mut line = vec![genesis];
        line.extend(best_line(&nodes, &children, genesis));
        let hashes: Vec<String> = line.iter().map(|&i| nodes[i].hash.clone()).collect();
        let head = hashes.last().cloned().unwrap_or_default();
        let state =
            state_at(&nodes, &head)?.ok_or("holder record: the winning line does not replay")?;
        Ok(Some(Resolved {
            line: hashes,
            state,
        }))
    }

    /// Check one phone approval (wire formats §13.4, steps 2 and 4): `head` is
    /// on the winning line, `device_id` is enrolled in the latest state, and
    /// `signature` is that phone's signature over `text`.
    pub fn verify_approval(
        &self,
        device_id: &str,
        head: &str,
        text: &str,
        signature: &str,
    ) -> Result<()> {
        let r = self.resolve()?.ok_or(
            "holder approval: the vault holds no record for this holder: send the holder record",
        )?;
        if !r.on_line(head) {
            if self
                .statements
                .iter()
                .any(|s| statement_hash(&s.text) == head)
            {
                return Err("holder approval: holder_head is on a losing line".into());
            }
            return Err("holder approval: unknown holder_head: send the holder record".into());
        }
        let d =
            r.state.devices.get(device_id).ok_or(
                "holder approval: the phone is not enrolled in the holder's latest record",
            )?;
        verify_device(&d.approval_key, text, signature)
    }
}

/// Replay the line from the genesis to `hash`. `None` when `hash` is unknown.
fn state_at(nodes: &[Node], hash: &str) -> Result<Option<HolderState>> {
    let by_hash: BTreeMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.hash.as_str(), i))
        .collect();
    let Some(&end) = by_hash.get(hash) else {
        return Ok(None);
    };
    let mut path = vec![end];
    let mut cur = end;
    while let Some(p) = &nodes[cur].st.prev {
        cur = *by_hash
            .get(p.as_str())
            .ok_or("holder record: a stored statement lost its prev")?;
        path.push(cur);
        if path.len() > nodes.len() {
            return Err("holder record: a cycle".into());
        }
    }
    path.reverse();
    let g = &nodes[path[0]];
    let mut state = HolderState::from_genesis(&g.st, &g.hash)?;
    for &i in &path[1..] {
        state.extend(&nodes[i].st, &nodes[i].hash)?;
    }
    Ok(Some(state))
}

/// The winning continuation below `from`: the statements after it, to a leaf.
fn best_line(nodes: &[Node], children: &BTreeMap<&str, Vec<usize>>, from: usize) -> Vec<usize> {
    let Some(kids) = children.get(nodes[from].hash.as_str()) else {
        return Vec::new();
    };
    let mut best: Option<Vec<usize>> = None;
    for &k in kids {
        let mut cand = vec![k];
        cand.extend(best_line(nodes, children, k));
        best = Some(match best {
            None => cand,
            Some(inc) => {
                if beats(nodes, &cand, &inc) {
                    cand
                } else {
                    inc
                }
            }
        });
    }
    best.unwrap_or_default()
}

/// Whether line `a` beats line `b`, both after the same fork (§7.1). `b` is
/// the one received first, so a tie keeps it (rule 3).
fn beats(nodes: &[Node], a: &[usize], b: &[usize]) -> bool {
    // Rule 1: a line with a root statement beats one without; between two,
    // the earlier issued_at of its first root statement, then the lower hash.
    let first_root = |l: &[usize]| {
        l.iter()
            .copied()
            .find(|&i| nodes[i].st.signer == Signer::Root)
    };
    match (first_root(a), first_root(b)) {
        (Some(_), None) => return true,
        (None, Some(_)) => return false,
        (Some(ra), Some(rb)) => {
            let (na, nb) = (&nodes[ra], &nodes[rb]);
            return (na.st.issued_at, &na.hash) < (nb.st.issued_at, &nb.hash);
        }
        (None, None) => {}
    }
    // Rule 2: a removal on one line voids what the removed phone signed on
    // the other, and what phones it (transitively) added signed. The line
    // that loses statements this way loses.
    //
    // A removal counts only if it is not itself voided, so a thief's phone
    // cannot void the owner's removal of it by removing the owner back.
    // Removals are taken in order of their distance from the fork; two at the
    // same distance are weighed together, so two phones removing each other
    // as their first act void each other and rule 3 decides.
    let voided = |l: &[usize], removed: &BTreeSet<String>| -> Vec<bool> {
        let mut tainted = removed.clone();
        l.iter()
            .map(|&i| {
                let Signer::Device(signer) = &nodes[i].st.signer else {
                    return false;
                };
                let v = tainted.contains(signer);
                if let (true, Kind::AddDevice { device_id, .. }) = (v, &nodes[i].st.kind) {
                    tainted.insert(device_id.clone());
                }
                v
            })
            .collect()
    };
    let removal = |l: &[usize], d: usize| match l.get(d).map(|&i| &nodes[i].st.kind) {
        Some(Kind::RemoveDevice { device_id }) => Some(device_id.clone()),
        _ => None,
    };
    let (mut by_a, mut by_b) = (BTreeSet::new(), BTreeSet::new());
    for d in 0..a.len().max(b.len()) {
        let (va, vb) = (voided(a, &by_b), voided(b, &by_a));
        let new_a = removal(a, d).filter(|_| !va[d]);
        let new_b = removal(b, d).filter(|_| !vb[d]);
        by_a.extend(new_a);
        by_b.extend(new_b);
    }
    let a_loses = voided(a, &by_b).contains(&true);
    let b_loses = voided(b, &by_a).contains(&true);
    // Rule 3: otherwise the line received first stands.
    b_loses && !a_loses
}

// ===========================================================================
//  Small helpers
// ===========================================================================

fn lower_hex64<'a>(s: &'a str, what: &str) -> Result<&'a str> {
    if s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(s)
    } else {
        Err(format!(
            "holder statement: {what} is not 64 lower hex digits"
        ))
    }
}

fn uint(s: &str, what: &str) -> Result<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!(
            "holder statement: {what} is not a canonical decimal"
        ));
    }
    s.parse()
        .map_err(|_| format!("holder statement: {what} is out of range"))
}

fn ed25519_pub(s: &str) -> Result<[u8; 32]> {
    let b = unhex(s)
        .filter(|b| b.len() == 32 && hex(b) == s)
        .ok_or("holder statement: a root key is 64 lower hex digits")?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Ok(out)
}

fn check_sec1(b: &[u8], what: &str) -> Result<()> {
    if b.len() != 65 || b[0] != 0x04 {
        return Err(format!(
            "holder statement: the {what} is not a SEC1 uncompressed P-256 point"
        ));
    }
    Ok(())
}

fn b64u(s: &str, what: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| format!("holder statement: {what} is not base64url without padding"))
}

/// Lower hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() & 1 == 1 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests;
