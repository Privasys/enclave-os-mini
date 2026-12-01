// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Shared holder vectors (wire formats §13.6): `testdata/holder_vectors.json`,
//! which wallets and clients check their own holder code against.
//!
//! P-256 signatures are randomised, so the file is not regenerated on every
//! run: `cargo test -- --ignored write_holder_vectors` writes a fresh one, and
//! the ordinary test replays the published file through the vault's own code
//! and checks every claim it makes (ids, hashes, texts, accepted and refused
//! statements, accepted and refused approvals).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use enclave_os_holder::{
    device_id, hex, holder_id, statement_hash, HolderRecord, SignedStatement, FORK_WINDOW_SECS,
    MAX_DEVICE_STATEMENTS, STATEMENT_DOMAIN,
};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};

/// Trusted time at which the vectors' statements are received.
const NOW: u64 = 1_800_000_000;
/// The test root's Ed25519 seed (a test key, published on purpose).
const ROOT_SEED: [u8; 32] = [7u8; 32];

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

struct Phone {
    pkcs8: Vec<u8>,
    key: EcdsaKeyPair,
    receive: Vec<u8>,
}

impl Phone {
    fn new() -> Phone {
        let rng = SystemRandom::new();
        let gen = |rng: &SystemRandom| {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
                .unwrap()
                .as_ref()
                .to_vec();
            let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, rng).unwrap();
            (pkcs8, key)
        };
        let (pkcs8, key) = gen(&rng);
        let (_, recv) = gen(&rng);
        Phone { pkcs8, key, receive: recv.public_key().as_ref().to_vec() }
    }
    fn sec1(&self) -> Vec<u8> {
        self.key.public_key().as_ref().to_vec()
    }
    fn id(&self) -> String {
        device_id(&self.sec1()).unwrap()
    }
    fn line(&self) -> String {
        format!("{} {} {} -", self.id(), hex(&self.sec1()), hex(&self.receive))
    }
    fn body(&self) -> String {
        format!("{}\n{}\n{}\n-", self.id(), hex(&self.sec1()), hex(&self.receive))
    }
    fn sign(&self, text: &str) -> String {
        b64(self.key.sign(&SystemRandom::new(), text.as_bytes()).unwrap().as_ref())
    }
    fn json(&self, name: &str) -> Value {
        json!({
            "name": name,
            "approval_key_pkcs8_b64u": b64(&self.pkcs8),
            "approval_key_sec1_hex": hex(&self.sec1()),
            "receive_key_sec1_hex": hex(&self.receive),
            "device_id": self.id(),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn text(hid: &str, seq: u64, prev: &str, kind: &str, signer: &str, body: &str, issued_at: u64) -> String {
    format!("{STATEMENT_DOMAIN}\n{hid}\n{seq}\n{prev}\n{kind}\n0\n{signer}\n{body}\n{issued_at}")
}

/// One step: a statement delivered at `now`, and what the vault must answer.
fn step(text: &str, signature: String, now: u64, expect: &str, error: &str) -> Value {
    json!({
        "statement": {"text": text, "signature": signature},
        "statement_hash": statement_hash(text),
        "received_at": now,
        "expect": expect,
        "error_contains": error,
    })
}

fn compute() -> Value {
    let root = Ed25519KeyPair::from_seed_unchecked(&ROOT_SEED).unwrap();
    let root_pub: [u8; 32] = root.public_key().as_ref().try_into().unwrap();
    let root_sign = |t: &str| b64(root.sign(t.as_bytes()).as_ref());
    let hid = holder_id(&root_pub);
    let (a, b, c) = (Phone::new(), Phone::new(), Phone::new());

    // The record: genesis (phones A, B), A adds C, A removes B.
    // A genesis lists its phones sorted ascending (wire formats §0).
    let mut phones = [a.line(), b.line()];
    phones.sort();
    let g = text(&hid, 0, "-", "genesis", "root", &format!("{}\n2\n{}\n{}", hex(&root_pub), phones[0], phones[1]), 100);
    let gh = statement_hash(&g);
    let s1 = text(&hid, 1, &gh, "add_device", &a.id(), &c.body(), 110);
    let s2 = text(&hid, 2, &statement_hash(&s1), "remove_device", &a.id(), &b.id(), 120);
    let head = statement_hash(&s2);
    let record = vec![
        step(&g, root_sign(&g), NOW, "accepted", ""),
        step(&s1, a.sign(&s1), NOW, "accepted", ""),
        step(&s2, a.sign(&s2), NOW, "accepted", ""),
    ];

    // Phone approvals of a delete (binding v2, formats §5 with §13.3).
    let members = vec!["1".repeat(64), "2".repeat(64)];
    let handle = "users/test-subject-1/holder-vector";
    let nonce = b64(&[9u8; 16]);
    let exp = NOW + 300;
    let approval_text = crate::v2::binding_v2_text(&members, "delete", handle, "-", 3, &hid, &head, &nonce, exp);
    let other_members = crate::v2::binding_v2_text(&[members[0].clone()], "delete", handle, "-", 3, &hid, &head, &nonce, exp);
    let approvals = vec![
        json!({"name": "an enrolled phone approves", "device_id": c.id(), "holder_head": head,
               "text": approval_text, "signature": c.sign(&approval_text), "expect": "accepted", "error_contains": ""}),
        json!({"name": "a removed phone", "device_id": b.id(), "holder_head": head,
               "text": approval_text, "signature": b.sign(&approval_text), "expect": "refused",
               "error_contains": "not enrolled"}),
        json!({"name": "signed over another member set", "device_id": c.id(), "holder_head": head,
               "text": approval_text, "signature": c.sign(&other_members), "expect": "refused",
               "error_contains": "does not verify"}),
        json!({"name": "an unknown head", "device_id": c.id(), "holder_head": "7".repeat(64),
               "text": approval_text, "signature": c.sign(&approval_text), "expect": "refused",
               "error_contains": "unknown holder_head"}),
    ];

    // Refused statements on that record.
    let around = text(&hid, 1, &gh, "remove_device", &b.id(), &a.id(), 130);
    let d = Phone::new();
    let old_branch = text(&hid, 1, &gh, "add_device", &a.id(), &d.body(), 140);
    let re_add = text(&hid, 3, &head, "add_device", &a.id(), &b.body(), 146);
    let refused = vec![
        json!({"name": "a removed phone branches around its removal", "step":
               step(&around, b.sign(&around), NOW, "refused", "final here")}),
        json!({"name": "an enrolled phone branches from a statement received more than a day ago", "step":
               step(&old_branch, a.sign(&old_branch), NOW + FORK_WINDOW_SECS + 1, "refused", "last day")}),
        json!({"name": "a removed phone added back", "step":
               step(&re_add, a.sign(&re_add), NOW, "refused", "never added back")}),
    ];

    // Quota: phone C signs MAX_DEVICE_STATEMENTS statements; the next is refused.
    let mut quota = Vec::new();
    let mut prev = head.clone();
    let mut seq = 3u64;
    let mut kept = Vec::new();
    for i in 0..=MAX_DEVICE_STATEMENTS {
        let (t, sig) = if i % 2 == 0 {
            let p = Phone::new();
            let t = text(&hid, seq, &prev, "add_device", &c.id(), &p.body(), 200 + seq);
            kept.push(p);
            let s = c.sign(&t);
            (t, s)
        } else {
            let p = kept.last().unwrap();
            let t = text(&hid, seq, &prev, "remove_device", &c.id(), &p.id(), 200 + seq);
            let s = c.sign(&t);
            (t, s)
        };
        let last = i == MAX_DEVICE_STATEMENTS;
        quota.push(step(&t, sig, NOW, if last { "refused" } else { "accepted" },
            if last { "as many statements" } else { "" }));
        prev = statement_hash(&t);
        seq += 1;
    }

    // Recovery: the root branches from the genesis and reaches the vault 30
    // days after it was signed; it is taken and wins, and an approval naming
    // the old head is then on a losing line. A second root line received
    // after it loses, though it is dated earlier: between root lines the
    // first received wins, never the earlier issued_at (§7.1 rule 1).
    let back = text(&hid, 1, &gh, "remove_device", "root", &a.id(), 150);
    let backdated = text(&hid, 1, &gh, "remove_device", "root", &b.id(), 101);
    let recovery = json!({
        "step": step(&back, root_sign(&back), NOW + 30 * FORK_WINDOW_SECS, "accepted", ""),
        "head_after": statement_hash(&back),
        "approval_on_the_old_line": {"device_id": c.id(), "holder_head": head, "text": approval_text,
            "signature": c.sign(&approval_text), "expect": "refused", "error_contains": "losing line"},
        "a_root_line_received_later": step(&backdated, root_sign(&backdated), NOW + 30 * FORK_WINDOW_SECS + 1, "accepted", ""),
        "head_after_both": statement_hash(&back),
    });

    json!({
        "about": "Holder vectors (wire formats §13.6). Test keys, published on purpose. Replay `record` in order into an empty record, then each case below from that state.",
        "received_now": NOW,
        "fork_window_secs": FORK_WINDOW_SECS,
        "max_device_statements": MAX_DEVICE_STATEMENTS,
        "root": {"seed_hex": hex(&ROOT_SEED), "public_hex": hex(&root_pub), "holder_id": hid},
        "phones": [a.json("A"), b.json("B"), c.json("C"), d.json("D")],
        "record": record,
        "head_after_record": head,
        "approval_binding": {"members": members, "op": "delete", "handle": handle, "target": "-",
            "policy_version": 3, "approver": hid, "holder_head": head, "nonce": nonce, "exp": exp,
            "text": approval_text},
        "approvals": approvals,
        "refused_statements": refused,
        "quota_after_record": quota,
        "recovery_after_record": recovery,
    })
}

fn signed(step: &Value) -> SignedStatement {
    SignedStatement {
        text: step["statement"]["text"].as_str().unwrap().into(),
        signature: step["statement"]["signature"].as_str().unwrap().into(),
    }
}

fn check_step(rec: &mut HolderRecord, s: &Value) {
    let got = rec.apply(&signed(s), s["received_at"].as_u64().unwrap());
    let want = s["error_contains"].as_str().unwrap();
    match (s["expect"].as_str().unwrap(), got) {
        ("accepted", Ok(true)) => {}
        ("refused", Err(e)) => assert!(e.contains(want), "{e} (want {want})"),
        (x, r) => panic!("expected {x}, got {r:?}"),
    }
    assert_eq!(statement_hash(&signed(s).text), s["statement_hash"].as_str().unwrap());
}

fn check_approval(rec: &HolderRecord, a: &Value) {
    let r = rec.verify_approval(
        a["device_id"].as_str().unwrap(),
        a["holder_head"].as_str().unwrap(),
        a["text"].as_str().unwrap(),
        a["signature"].as_str().unwrap(),
    );
    let want = a["error_contains"].as_str().unwrap();
    match (a["expect"].as_str().unwrap(), r) {
        ("accepted", Ok(())) => {}
        ("refused", Err(e)) => assert!(e.contains(want), "{e} (want {want})"),
        (x, r) => panic!("{}: expected {x}, got {r:?}", a["name"]),
    }
}

fn after_record(v: &Value) -> HolderRecord {
    let mut rec = HolderRecord::new(v["root"]["holder_id"].as_str().unwrap()).unwrap();
    for s in v["record"].as_array().unwrap() {
        check_step(&mut rec, s);
    }
    rec
}

#[test]
#[ignore]
fn write_holder_vectors() {
    let v = serde_json::to_string_pretty(&compute()).unwrap();
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/holder_vectors.json"), v + "\n").unwrap();
}

#[test]
fn the_published_holder_vectors_hold() {
    let v: Value = serde_json::from_str(include_str!("../testdata/holder_vectors.json")).unwrap();
    // Identifiers.
    let seed: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&v["root"]["seed_hex"].as_str().unwrap()[i * 2..i * 2 + 2], 16).unwrap()).collect();
    let root = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let root_pub: [u8; 32] = root.public_key().as_ref().try_into().unwrap();
    assert_eq!(hex(&root_pub), v["root"]["public_hex"].as_str().unwrap());
    assert_eq!(holder_id(&root_pub), v["root"]["holder_id"].as_str().unwrap());
    for p in v["phones"].as_array().unwrap() {
        let sec1: Vec<u8> = (0..65).map(|i| u8::from_str_radix(&p["approval_key_sec1_hex"].as_str().unwrap()[i * 2..i * 2 + 2], 16).unwrap()).collect();
        assert_eq!(device_id(&sec1).unwrap(), p["device_id"].as_str().unwrap());
    }
    // The approval text is the vault's binding v2 text.
    let b = &v["approval_binding"];
    let members: Vec<String> = b["members"].as_array().unwrap().iter().map(|m| m.as_str().unwrap().to_string()).collect();
    assert_eq!(
        crate::v2::binding_v2_text(&members, b["op"].as_str().unwrap(), b["handle"].as_str().unwrap(),
            b["target"].as_str().unwrap(), b["policy_version"].as_u64().unwrap() as u32,
            b["approver"].as_str().unwrap(), b["holder_head"].as_str().unwrap(),
            b["nonce"].as_str().unwrap(), b["exp"].as_u64().unwrap()),
        b["text"].as_str().unwrap()
    );
    // The record, then each case from it.
    let rec = after_record(&v);
    assert_eq!(rec.resolve().unwrap().unwrap().head(), v["head_after_record"].as_str().unwrap());
    for a in v["approvals"].as_array().unwrap() {
        check_approval(&rec, a);
    }
    for r in v["refused_statements"].as_array().unwrap() {
        check_step(&mut rec.clone(), &r["step"]);
    }
    let mut q = rec.clone();
    for s in v["quota_after_record"].as_array().unwrap() {
        check_step(&mut q, s);
    }
    let mut back = rec.clone();
    check_step(&mut back, &v["recovery_after_record"]["step"]);
    assert_eq!(back.resolve().unwrap().unwrap().head(), v["recovery_after_record"]["head_after"].as_str().unwrap());
    check_approval(&back, &v["recovery_after_record"]["approval_on_the_old_line"]);
    check_step(&mut back, &v["recovery_after_record"]["a_root_line_received_later"]);
    assert_eq!(back.resolve().unwrap().unwrap().head(), v["recovery_after_record"]["head_after_both"].as_str().unwrap());
}
