// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

use super::*;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

struct Root(Ed25519KeyPair);

impl Root {
    fn new() -> Root {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Root(Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap())
    }
    fn public(&self) -> [u8; 32] {
        self.0.public_key().as_ref().try_into().unwrap()
    }
    fn sign(&self, text: &str) -> SignedStatement {
        SignedStatement {
            text: text.into(),
            signature: URL_SAFE_NO_PAD.encode(self.0.sign(text.as_bytes())),
        }
    }
}

struct Phone {
    approval: EcdsaKeyPair,
    receive: Vec<u8>,
}

impl Phone {
    fn new() -> Phone {
        let rng = SystemRandom::new();
        let kp = |rng: &SystemRandom| {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng).unwrap();
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), rng).unwrap()
        };
        let approval = kp(&rng);
        let receive = kp(&rng).public_key().as_ref().to_vec();
        Phone { approval, receive }
    }
    fn id(&self) -> String {
        device_id(self.approval.public_key().as_ref()).unwrap()
    }
    fn line(&self) -> String {
        format!(
            "{} {} {} -",
            self.id(),
            hex(self.approval.public_key().as_ref()),
            hex(&self.receive)
        )
    }
    fn body(&self) -> String {
        format!(
            "{}\n{}\n{}\n-",
            self.id(),
            hex(self.approval.public_key().as_ref()),
            hex(&self.receive)
        )
    }
    fn signature(&self, text: &str) -> String {
        let rng = SystemRandom::new();
        URL_SAFE_NO_PAD.encode(self.approval.sign(&rng, text.as_bytes()).unwrap())
    }
    fn sign(&self, text: &str) -> SignedStatement {
        SignedStatement {
            text: text.into(),
            signature: self.signature(text),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn text(
    hid: &str,
    seq: u64,
    prev: &str,
    kind: &str,
    epoch: u64,
    signer: &str,
    body: &str,
    at: u64,
) -> String {
    format!("{STATEMENT_DOMAIN}\n{hid}\n{seq}\n{prev}\n{kind}\n{epoch}\n{signer}\n{body}\n{at}")
}

/// A holder with phones `a` and `b`, and its record holding the genesis.
fn holder() -> (Root, Phone, Phone, HolderRecord, String) {
    let (root, a, b) = (Root::new(), Phone::new(), Phone::new());
    let hid = holder_id(&root.public());
    let g = text(
        &hid,
        0,
        "-",
        "genesis",
        0,
        "root",
        &format!("{}\n2\n{}\n{}", hex(&root.public()), a.line(), b.line()),
        100,
    );
    let mut rec = HolderRecord::new(&hid).unwrap();
    assert!(rec.apply(&root.sign(&g)).unwrap());
    let gh = statement_hash(&g);
    (root, a, b, rec, gh)
}

#[test]
fn genesis_names_its_root_and_phones() {
    let (_root, a, b, rec, gh) = holder();
    let r = rec.resolve().unwrap().unwrap();
    assert_eq!(r.head(), gh);
    assert!(r.state.devices.contains_key(&a.id()) && r.state.devices.contains_key(&b.id()));
    // The same statement again is not stored twice.
    let mut rec2 = rec.clone();
    let again = rec.statements[0].clone();
    assert!(!rec2
        .apply(&SignedStatement {
            text: again.text,
            signature: again.signature
        })
        .unwrap());
}

#[test]
fn genesis_is_refused_when_it_does_not_prove_itself() {
    let (root, other, a) = (Root::new(), Root::new(), Phone::new());
    let hid = holder_id(&root.public());
    let body = format!("{}\n1\n{}", hex(&root.public()), a.line());
    let g = text(&hid, 0, "-", "genesis", 0, "root", &body, 1);
    let mut rec = HolderRecord::new(&hid).unwrap();
    // Signed by another key.
    assert!(rec.apply(&other.sign(&g)).is_err());
    // A holder_id that is not the hash of the root it names.
    let wrong = text(
        &holder_id(&other.public()),
        0,
        "-",
        "genesis",
        0,
        "root",
        &body,
        1,
    );
    let mut rec2 = HolderRecord::new(&holder_id(&other.public())).unwrap();
    assert!(rec2.apply(&other.sign(&wrong)).is_err());
    // A device line whose id is not its key's hash.
    let bad = format!(
        "{}\n1\n{} {}",
        hex(&root.public()),
        "0".repeat(64),
        &a.line()[65..]
    );
    assert!(rec
        .apply(&root.sign(&text(&hid, 0, "-", "genesis", 0, "root", &bad, 1)))
        .is_err());
    assert!(rec.apply(&root.sign(&g)).unwrap());
    assert!(rec.resolve().unwrap().is_some());
}

#[test]
fn a_phone_adds_and_removes_phones() {
    let (_root, a, b, mut rec, gh) = holder();
    let c = Phone::new();
    let add = text(
        &rec.holder_id,
        1,
        &gh,
        "add_device",
        0,
        &a.id(),
        &c.body(),
        110,
    );
    assert!(rec.apply(&a.sign(&add)).unwrap());
    let rm = text(
        &rec.holder_id,
        2,
        &statement_hash(&add),
        "remove_device",
        0,
        &c.id(),
        &b.id(),
        120,
    );
    assert!(rec.apply(&c.sign(&rm)).unwrap());
    let r = rec.resolve().unwrap().unwrap();
    assert_eq!(r.head(), statement_hash(&rm));
    assert!(r.state.devices.contains_key(&c.id()) && !r.state.devices.contains_key(&b.id()));
    // The removed phone can no longer sign a statement after it.
    let late = text(
        &rec.holder_id,
        3,
        &statement_hash(&rm),
        "remove_device",
        0,
        &b.id(),
        &a.id(),
        130,
    );
    assert!(rec.apply(&b.sign(&late)).is_err());
}

#[test]
fn statements_are_refused_out_of_order_or_badly_signed() {
    let (root, a, _b, mut rec, gh) = holder();
    let c = Phone::new();
    let hid = rec.holder_id.clone();
    // Unknown prev.
    assert!(rec
        .apply(&a.sign(&text(
            &hid,
            1,
            &"1".repeat(64),
            "add_device",
            0,
            &a.id(),
            &c.body(),
            1
        )))
        .is_err());
    // Wrong seq.
    assert!(rec
        .apply(&a.sign(&text(&hid, 2, &gh, "add_device", 0, &a.id(), &c.body(), 1)))
        .is_err());
    // Signed by a phone other than the one named.
    assert!(rec
        .apply(&c.sign(&text(&hid, 1, &gh, "add_device", 0, &a.id(), &c.body(), 1)))
        .is_err());
    // A phone cannot move the root.
    let mv = format!("{}\n1\n-", hex(&Root::new().public()));
    assert!(rec
        .apply(&a.sign(&text(&hid, 1, &gh, "move_root", 0, &a.id(), &mv, 1)))
        .is_err());
    // The root can, to epoch + 1 only.
    let bad = format!("{}\n2\n-", hex(&Root::new().public()));
    assert!(rec
        .apply(&root.sign(&text(&hid, 1, &gh, "move_root", 0, "root", &bad, 1)))
        .is_err());
    assert!(rec
        .apply(&root.sign(&text(&hid, 1, &gh, "move_root", 0, "root", &mv, 1)))
        .unwrap());
    // A second genesis.
    let g2 = text(
        &hid,
        0,
        "-",
        "genesis",
        0,
        "root",
        &format!("{}\n1\n{}", hex(&root.public()), c.line()),
        5,
    );
    assert!(rec.apply(&root.sign(&g2)).is_err());
    // Non-canonical numbers.
    assert!(Statement::parse(
        &text(&hid, 1, &gh, "remove_device", 0, &a.id(), &a.id(), 1).replace("\n1\n", "\n01\n")
    )
    .is_err());
}

#[test]
fn after_a_root_move_the_new_root_signs() {
    let (old, a, b, mut rec, gh) = holder();
    let new = Root::new();
    let mv = text(
        &rec.holder_id,
        1,
        &gh,
        "move_root",
        0,
        "root",
        &format!("{}\n1\n-", hex(&new.public())),
        10,
    );
    assert!(rec.apply(&old.sign(&mv)).unwrap());
    let rm = text(
        &rec.holder_id,
        2,
        &statement_hash(&mv),
        "remove_device",
        1,
        "root",
        &b.id(),
        20,
    );
    assert!(rec.apply(&old.sign(&rm)).is_err());
    assert!(rec.apply(&new.sign(&rm)).unwrap());
    // A statement must name the current epoch.
    let stale = text(
        &rec.holder_id,
        3,
        &statement_hash(&rm),
        "remove_device",
        0,
        &a.id(),
        &a.id(),
        30,
    );
    assert!(rec.apply(&a.sign(&stale)).is_err());
}

// §7.1 rule 2: a stolen phone adds a phone while the owner's other phone
// removes it. The thief's line loses, whatever arrived first.
#[test]
fn a_removal_beats_the_removed_phones_line() {
    for thief_first in [true, false] {
        let (_root, owner, stolen, mut rec, gh) = holder();
        let extra = Phone::new();
        let hid = rec.holder_id.clone();
        let theft = text(
            &hid,
            1,
            &gh,
            "add_device",
            0,
            &stolen.id(),
            &extra.body(),
            50,
        );
        let more = text(
            &hid,
            2,
            &statement_hash(&theft),
            "remove_device",
            0,
            &extra.id(),
            &owner.id(),
            51,
        );
        let removal = text(
            &hid,
            1,
            &gh,
            "remove_device",
            0,
            &owner.id(),
            &stolen.id(),
            60,
        );
        let thief = [stolen.sign(&theft), extra.sign(&more)];
        let honest = owner.sign(&removal);
        if thief_first {
            for s in &thief {
                rec.apply(s).unwrap();
            }
            rec.apply(&honest).unwrap();
        } else {
            rec.apply(&honest).unwrap();
            for s in &thief {
                rec.apply(s).unwrap();
            }
        }
        let r = rec.resolve().unwrap().unwrap();
        assert_eq!(
            r.head(),
            statement_hash(&removal),
            "thief first: {thief_first}"
        );
        assert!(r.state.devices.contains_key(&owner.id()));
        assert!(
            !r.state.devices.contains_key(&stolen.id())
                && !r.state.devices.contains_key(&extra.id())
        );
        // An approval from the thief's phones, or naming the thief's head, fails.
        let sig = extra.signature("approval text");
        assert!(rec
            .verify_approval(&extra.id(), &statement_hash(&more), "approval text", &sig)
            .is_err());
        let sig = stolen.signature("approval text");
        assert!(rec
            .verify_approval(
                &stolen.id(),
                &statement_hash(&removal),
                "approval text",
                &sig
            )
            .is_err());
        let sig = owner.signature("approval text");
        rec.verify_approval(
            &owner.id(),
            &statement_hash(&removal),
            "approval text",
            &sig,
        )
        .unwrap();
        // The owner's earlier head stays valid: it is on the winning line.
        rec.verify_approval(&owner.id(), &gh, "approval text", &sig)
            .unwrap();
    }
}

// §7.1 rule 1: a root statement beats any line of phones.
#[test]
fn the_root_beats_phones() {
    let (root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let by_phone = text(&hid, 1, &gh, "remove_device", 0, &a.id(), &b.id(), 10);
    let by_root = text(&hid, 1, &gh, "remove_device", 0, "root", &a.id(), 20);
    rec.apply(&a.sign(&by_phone)).unwrap();
    rec.apply(&root.sign(&by_root)).unwrap();
    let r = rec.resolve().unwrap().unwrap();
    assert_eq!(r.head(), statement_hash(&by_root));
    assert!(r.state.devices.contains_key(&b.id()) && !r.state.devices.contains_key(&a.id()));
}

// §7.1 rule 1, between two root lines: the earlier issued_at.
#[test]
fn between_root_lines_the_earlier_wins() {
    let (root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let late = text(&hid, 1, &gh, "remove_device", 0, "root", &a.id(), 30);
    let early = text(&hid, 1, &gh, "remove_device", 0, "root", &b.id(), 20);
    rec.apply(&root.sign(&late)).unwrap();
    rec.apply(&root.sign(&early)).unwrap();
    assert_eq!(
        rec.resolve().unwrap().unwrap().head(),
        statement_hash(&early)
    );
}

// §7.1 rule 3: two unrelated phone lines; the first received stands.
#[test]
fn otherwise_the_first_received_stands() {
    let (_root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let (c, d) = (Phone::new(), Phone::new());
    let first = text(&hid, 1, &gh, "add_device", 0, &a.id(), &c.body(), 10);
    let second = text(&hid, 1, &gh, "add_device", 0, &b.id(), &d.body(), 5);
    rec.apply(&a.sign(&first)).unwrap();
    rec.apply(&b.sign(&second)).unwrap();
    let r = rec.resolve().unwrap().unwrap();
    assert_eq!(r.head(), statement_hash(&first));
    // An approval naming the losing line's head is refused as such.
    let sig = b.signature("t");
    let err = rec
        .verify_approval(&b.id(), &statement_hash(&second), "t", &sig)
        .unwrap_err();
    assert!(err.contains("losing line"), "{err}");
}

#[test]
fn an_approval_is_the_phones_signature_over_the_exact_text() {
    let (_root, a, b, rec, gh) = holder();
    let sig = a.signature("privasys-vault-approval/v2\n1");
    rec.verify_approval(&a.id(), &gh, "privasys-vault-approval/v2\n1", &sig)
        .unwrap();
    assert!(rec
        .verify_approval(&a.id(), &gh, "privasys-vault-approval/v2\n2", &sig)
        .is_err());
    assert!(rec
        .verify_approval(&b.id(), &gh, "privasys-vault-approval/v2\n1", &sig)
        .is_err());
    let unknown = rec
        .verify_approval(
            &a.id(),
            &"2".repeat(64),
            "privasys-vault-approval/v2\n1",
            &sig,
        )
        .unwrap_err();
    assert!(unknown.contains("send the holder record"), "{unknown}");
    let empty = HolderRecord::new(&rec.holder_id).unwrap();
    assert!(empty.verify_approval(&a.id(), &gh, "x", &sig).is_err());
}

#[test]
fn a_record_survives_its_stored_form() {
    let (_root, a, _b, mut rec, gh) = holder();
    let c = Phone::new();
    rec.apply(&a.sign(&text(
        &rec.holder_id.clone(),
        1,
        &gh,
        "add_device",
        0,
        &a.id(),
        &c.body(),
        1,
    )))
    .unwrap();
    let back: HolderRecord = serde_json_roundtrip(&rec);
    assert_eq!(back.resolve().unwrap(), rec.resolve().unwrap());
}

fn serde_json_roundtrip(rec: &HolderRecord) -> HolderRecord {
    // The vault stores the record as JSON.
    serde_json::from_str(&serde_json::to_string(rec).unwrap()).unwrap()
}

// §7.1 rule 2 as refined in §13.5: two phones removing each other as their
// first act void each other, so rule 3 decides: the first received stands.
#[test]
fn two_phones_removing_each_other_fall_to_the_first_received() {
    for a_first in [true, false] {
        let (_root, a, b, mut rec, gh) = holder();
        let hid = rec.holder_id.clone();
        let a_removes_b = text(&hid, 1, &gh, "remove_device", 0, &a.id(), &b.id(), 10);
        let b_removes_a = text(&hid, 1, &gh, "remove_device", 0, &b.id(), &a.id(), 10);
        let (first, second) = if a_first {
            (a.sign(&a_removes_b), b.sign(&b_removes_a))
        } else {
            (b.sign(&b_removes_a), a.sign(&a_removes_b))
        };
        rec.apply(&first).unwrap();
        rec.apply(&second).unwrap();
        assert_eq!(
            rec.resolve().unwrap().unwrap().head(),
            statement_hash(&first.text)
        );
    }
}
