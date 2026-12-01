// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! App approval vectors (wire formats §16, Security's conditions §16.4): the
//! approval text with no vault members, for an app operation, written from the
//! vault's own text builder to `testdata/app_approval_vectors.json` and replayed.
//! The runtime (`enclave-os-virtual/internal/apppolicy`), Drive, privasys.id and
//! the wallet check what they build against it.
//!
//! An app approval and a vault approval share one text format; the members
//! line separates them. A vault refuses a text that names no member (shown
//! here with the vault's own check); the runtime rebuilds its text with no
//! members, so a vault approval never matches there.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};

use crate::v2::{binding_v2_text, check_members, hex, vault_op_v2};

const APP: &str = "0123456789abcdef0123456789abcdef";
const OTHER_APP: &str = "fedcba9876543210fedcba9876543210";
const SEQ: u32 = 31;
const EXP: u64 = 1_764_000_600;
const APPROVER: &str = "oidc:0:test-subject-1";

/// A policy document, as the CLI signs it and the platform stores it. The
/// target is SHA-256 over these exact bytes, never a re-encoded copy.
fn document(app: &str, seq: u32) -> String {
    format!(r#"{{"v":1,"app_id":"{app}","seq":{seq},"owners":["test-subject-1"]}}"#)
}

fn target(doc: &str) -> String {
    hex(&crate::sha256(doc.as_bytes()))
}

fn nonce() -> String {
    URL_SAFE_NO_PAD.encode([5u8; 16])
}

/// The text an app policy approval signs: no members, the handle built by the
/// checker from the app id it loaded, the document's digest and seq.
fn app_policy_text(app: &str, doc: &str, seq: u32) -> String {
    binding_v2_text(&[], "app_policy", &format!("app:{app}:policy"), &target(doc), seq, APPROVER, "-", &nonce(), EXP)
}

/// What the runtime does with a token's `vault_op`: rebuild the text from the
/// document in hand and the app it loaded, and compare.
fn runtime_accepts(app: &str, doc: &str, seq: u32, vault_op: &str) -> Result<(), String> {
    if vault_op_v2(&app_policy_text(app, doc, seq)) == vault_op {
        Ok(())
    } else {
        Err("the approval does not bind this document".into())
    }
}

/// A Drive recovery (§16.1, settled with Drive 2026-12-01): it installs no key
/// and no holder; at quorum Drive mints a tenant-wide read grant for the
/// grantee, valid for the TTL. The target binds that grant; the reason enters
/// only the hash, never a line of the text. Recovery ids are UUIDs.
const RID: &str = "3f2a6c1e-8b4d-4e2a-9c1f-0a1b2c3d4e5f";
const TENANT: &str = "6b1d0f3e-2c4a-4f5b-8e7d-9a0b1c2d3e4f";
const GRANTEE: &str = "test-subject-2";
const TTL: u64 = 3600;
const REASON: &str = "Owner lost every phone";

fn recovery_target(rid: &str, tenant: &str, grantee: &str, ttl: u64, reason: &str) -> String {
    hex(&crate::sha256(
        format!("privasys-drive-recovery/v2\n{rid}\n{tenant}\n{grantee}\nread\n{ttl}\n{reason}").as_bytes(),
    ))
}

fn app_recovery_text(app: &str, rid: &str, target: &str) -> String {
    binding_v2_text(&[], "app_recovery", &format!("app:{app}:recover:{rid}"), target, 0, APPROVER, "-", &nonce(), EXP)
}

fn compute() -> Value {
    let doc = document(APP, SEQ);
    let text = app_policy_text(APP, &doc, SEQ);
    let op = vault_op_v2(&text);

    // A vault approval over the same fields: one member named.
    let members = vec!["1".repeat(64)];
    let vault_text = binding_v2_text(&members, "app_policy", &format!("app:{APP}:policy"), &target(&doc), SEQ, APPROVER, "-", &nonce(), EXP);
    // The same approval for another app, and for another document.
    let other_doc = document(APP, SEQ + 1);
    let other_app_text = app_policy_text(OTHER_APP, &document(OTHER_APP, SEQ), SEQ);
    let other_doc_text = app_policy_text(APP, &other_doc, SEQ + 1);

    let rtarget = recovery_target(RID, TENANT, GRANTEE, TTL, REASON);
    let rtext = app_recovery_text(APP, RID, &rtarget);
    let longer = recovery_target(RID, TENANT, GRANTEE, TTL * 24, REASON);
    let longer_text = app_recovery_text(APP, RID, &longer);

    json!({
        "about": "App approval vectors (wire formats §16, §16.4). The approval text with no vault members; vault_op = b64u(SHA-256(text)). app_policy: target = hex SHA-256 of the document bytes exactly as signed and stored, policy version = the document's seq. app_recovery (Drive): target = hex SHA-256 of \"privasys-drive-recovery/v2\\n<recovery id>\\n<tenant id>\\n<grantee sub>\\nread\\n<ttl seconds>\\n<reason>\", policy version 0, recovery ids are UUIDs.",
        "app_recovery": {
            "app_id": APP,
            "recovery_id": RID,
            "tenant_id": TENANT,
            "grantee_sub": GRANTEE,
            "ttl_seconds": TTL,
            "reason": REASON,
            "target": rtarget,
            "approver": APPROVER,
            "nonce": nonce(),
            "exp": EXP,
            "text": rtext,
            "vault_op": vault_op_v2(&rtext),
            "refused": [
                {"name": "the same recovery with a longer grant (ttl_seconds 86400)", "text": longer_text, "vault_op": vault_op_v2(&longer_text)},
            ],
        },
        "app_policy": {
            "app_id": APP,
            "document": doc,
            "target": target(&doc),
            "seq": SEQ,
            "approver": APPROVER,
            "nonce": nonce(),
            "exp": EXP,
            "text": text,
            "vault_op": op,
        },
        "refused": [
            {"name": "the app approval presented to a vault", "where": "vault",
             "members": [], "error_contains": "binding names no members"},
            {"name": "a vault approval presented to the runtime", "where": "runtime",
             "text": vault_text, "vault_op": vault_op_v2(&vault_text)},
            {"name": "an approval for another app", "where": "runtime",
             "text": other_app_text, "vault_op": vault_op_v2(&other_app_text)},
            {"name": "an approval for another document", "where": "runtime",
             "document": other_doc, "text": other_doc_text, "vault_op": vault_op_v2(&other_doc_text)},
        ],
    })
}

#[test]
#[ignore]
fn write_app_approval_vectors() {
    let v = serde_json::to_string_pretty(&compute()).unwrap();
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/app_approval_vectors.json"), v + "\n").unwrap();
}

#[test]
fn the_published_app_approval_vectors_hold() {
    let v: Value = serde_json::from_str(include_str!("../testdata/app_approval_vectors.json")).unwrap();
    assert_eq!(v, compute(), "the vectors are what the code writes");
    let a = &v["app_policy"];
    let doc = a["document"].as_str().unwrap();
    // The text starts with the domain and a member count of 0.
    let text = a["text"].as_str().unwrap();
    assert!(text.starts_with("privasys-vault-approval/v2\n0\napp_policy\n"), "{text}");
    // The runtime accepts it for this app and this document.
    runtime_accepts(APP, doc, SEQ, a["vault_op"].as_str().unwrap()).unwrap();
    for r in v["refused"].as_array().unwrap() {
        match r["where"].as_str().unwrap() {
            "vault" => {
                let e = check_members(&[], &"1".repeat(64)).unwrap_err();
                assert!(e.contains(r["error_contains"].as_str().unwrap()), "{e}");
            }
            "runtime" => {
                let e = runtime_accepts(APP, doc, SEQ, r["vault_op"].as_str().unwrap()).unwrap_err();
                assert!(e.contains("does not bind"), "{}: {e}", r["name"]);
            }
            w => panic!("unknown checker {w}"),
        }
    }
    // The recovery: Drive rebuilds the target from its own record.
    let r = &v["app_recovery"];
    let t = recovery_target(RID, TENANT, GRANTEE, TTL, REASON);
    assert_eq!(r["target"].as_str().unwrap(), t);
    let text = app_recovery_text(APP, RID, &t);
    assert!(text.starts_with("privasys-vault-approval/v2\n0\napp_recovery\n"), "{text}");
    assert_eq!(r["vault_op"].as_str().unwrap(), vault_op_v2(&text));
    for x in r["refused"].as_array().unwrap() {
        assert_ne!(x["vault_op"].as_str().unwrap(), vault_op_v2(&text), "{}", x["name"]);
    }
}
