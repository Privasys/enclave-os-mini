// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

use super::*;

/// Trusted time in the tests: every statement is received now.
const NOW: u64 = 1_800_000_000;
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
    // `at` is seconds after the test clock.
    format!("{STATEMENT_DOMAIN}\n{hid}\n{seq}\n{prev}\n{kind}\n{epoch}\n{signer}\n{body}\n{}", NOW + at)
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
        &genesis_body(&hex(&root.public()), &[a.line(), b.line()]),
        100,
    );
    let mut rec = HolderRecord::new(&hid).unwrap();
    assert!(rec.apply(&root.sign(&g), NOW).unwrap());
    let gh = statement_hash(&g);
    (root, a, b, rec, gh)
}

/// A genesis body: the root, then its phones sorted ascending (wire formats §0).
fn genesis_body(root_hex: &str, phones: &[String]) -> String {
    let mut lines = phones.to_vec();
    lines.sort();
    format!("{}\n{}\n{}", root_hex, lines.len(), lines.join("\n"))
}

// Wallet's review 2026-12-01: a genesis's phones are a set, written sorted.
#[test]
fn a_genesis_with_unsorted_phones_is_refused() {
    let (root, a, b) = (Root::new(), Phone::new(), Phone::new());
    let hid = holder_id(&root.public());
    let mut lines = [a.line(), b.line()];
    lines.sort();
    lines.reverse();
    let body = format!("{}\n2\n{}\n{}", hex(&root.public()), lines[0], lines[1]);
    let mut rec = HolderRecord::new(&hid).unwrap();
    let g = root.sign(&text(&hid, 0, "-", "genesis", 0, "root", &body, 1));
    let e = rec.apply(&g, NOW).unwrap_err();
    assert!(e.contains("sorted ascending"), "{e}");
    // A record stored before the check still replays (Security, 2026-12-01).
    let stored = HolderRecord {
        holder_id: hid.clone(),
        statements: vec![StoredStatement { text: g.text.clone(), signature: g.signature.clone(), received_at: NOW }],
    };
    let r = stored.resolve().unwrap().unwrap();
    assert!(r.state.devices.contains_key(&a.id()) && r.state.devices.contains_key(&b.id()));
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
        }, NOW)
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
    assert!(rec.apply(&other.sign(&g), NOW).is_err());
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
    assert!(rec2.apply(&other.sign(&wrong), NOW).is_err());
    // A device line whose id is not its key's hash.
    let bad = format!(
        "{}\n1\n{} {}",
        hex(&root.public()),
        "0".repeat(64),
        &a.line()[65..]
    );
    assert!(rec
        .apply(&root.sign(&text(&hid, 0, "-", "genesis", 0, "root", &bad, 1)), NOW)
        .is_err());
    assert!(rec.apply(&root.sign(&g), NOW).unwrap());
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
    assert!(rec.apply(&a.sign(&add), NOW).unwrap());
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
    assert!(rec.apply(&c.sign(&rm), NOW).unwrap());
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
    assert!(rec.apply(&b.sign(&late), NOW).is_err());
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
        )), NOW)
        .is_err());
    // Wrong seq.
    assert!(rec
        .apply(&a.sign(&text(&hid, 2, &gh, "add_device", 0, &a.id(), &c.body(), 1)), NOW)
        .is_err());
    // Signed by a phone other than the one named.
    assert!(rec
        .apply(&c.sign(&text(&hid, 1, &gh, "add_device", 0, &a.id(), &c.body(), 1)), NOW)
        .is_err());
    // A phone cannot move the root.
    let mv = format!("{}\n1\n-", hex(&Root::new().public()));
    assert!(rec
        .apply(&a.sign(&text(&hid, 1, &gh, "move_root", 0, &a.id(), &mv, 1)), NOW)
        .is_err());
    // The root can, to epoch + 1 only.
    let bad = format!("{}\n2\n-", hex(&Root::new().public()));
    assert!(rec
        .apply(&root.sign(&text(&hid, 1, &gh, "move_root", 0, "root", &bad, 1)), NOW)
        .is_err());
    assert!(rec
        .apply(&root.sign(&text(&hid, 1, &gh, "move_root", 0, "root", &mv, 1)), NOW)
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
    assert!(rec.apply(&root.sign(&g2), NOW).is_err());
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
    assert!(rec.apply(&old.sign(&mv), NOW).unwrap());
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
    assert!(rec.apply(&old.sign(&rm), NOW).is_err());
    assert!(rec.apply(&new.sign(&rm), NOW).unwrap());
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
    assert!(rec.apply(&a.sign(&stale), NOW).is_err());
}

// §7.1 rule 2 with removals final at a vault (security review 2026-11-30): a
// stolen phone adds a phone while the owner's other phone removes it; the
// first removal to reach the vault stands there.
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
            // The thief's removal of the owner reached this vault first: it is
            // final here, and the owner's phone signs nothing more. The owner
            // takes the record back with the recovery phrase (root beats).
            for s in &thief {
                rec.apply(s, NOW).unwrap();
            }
            let e = rec.apply(&honest, NOW).unwrap_err();
            assert!(e.contains("final here"), "{e}");
            assert_eq!(rec.resolve().unwrap().unwrap().head(), statement_hash(&more));
            continue;
        }
        rec.apply(&honest, NOW).unwrap();
        // The owner's removal reached this vault first: the stolen phone, and
        // so the phone it would add, sign nothing more.
        let e = rec.apply(&thief[0], NOW).unwrap_err();
        assert!(e.contains("final here"), "{e}");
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
    rec.apply(&a.sign(&by_phone), NOW).unwrap();
    rec.apply(&root.sign(&by_root), NOW).unwrap();
    let r = rec.resolve().unwrap().unwrap();
    assert_eq!(r.head(), statement_hash(&by_root));
    assert!(r.state.devices.contains_key(&b.id()) && !r.state.devices.contains_key(&a.id()));
}

// §7.1 rule 1, between two root lines: the one this vault received first,
// whatever their dates (a signer chooses its issued_at).
#[test]
fn between_root_lines_the_first_received_wins() {
    let (root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let first = text(&hid, 1, &gh, "remove_device", 0, "root", &a.id(), 30);
    let backdated = text(&hid, 1, &gh, "remove_device", 0, "root", &b.id(), 0);
    rec.apply(&root.sign(&first), NOW).unwrap();
    rec.apply(&root.sign(&backdated), NOW).unwrap();
    assert_eq!(rec.resolve().unwrap().unwrap().head(), statement_hash(&first));
}

// §7.1 rule 3: two unrelated phone lines; the first received stands.
#[test]
fn otherwise_the_first_received_stands() {
    let (_root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let (c, d) = (Phone::new(), Phone::new());
    let first = text(&hid, 1, &gh, "add_device", 0, &a.id(), &c.body(), 10);
    let second = text(&hid, 1, &gh, "add_device", 0, &b.id(), &d.body(), 5);
    rec.apply(&a.sign(&first), NOW).unwrap();
    rec.apply(&b.sign(&second), NOW).unwrap();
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
    )), NOW)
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
        rec.apply(&first, NOW).unwrap();
        // The first removal is final here: the removed phone's own removal
        // is refused.
        assert!(rec.apply(&second, NOW).unwrap_err().contains("final here"));
        assert_eq!(
            rec.resolve().unwrap().unwrap().head(),
            statement_hash(&first.text)
        );
    }
}

// Security review 2026-11-30, finding 1: the owner adds a phone, then removes
// the stolen one; the thief then branches from the genesis and removes the
// owner's phone as their first act. The removal reached this vault first, so
// the stolen phone signs nothing more here.
#[test]
fn sec_a_stolen_phone_cannot_branch_around_its_removal() {
    let (_root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let c = Phone::new();
    let s1 = text(&hid, 1, &gh, "add_device", 0, &a.id(), &c.body(), 200);
    assert!(rec.apply(&a.sign(&s1), NOW).unwrap());
    let s2 = text(&hid, 2, &statement_hash(&s1), "remove_device", 0, &a.id(), &b.id(), 300);
    assert!(rec.apply(&a.sign(&s2), NOW).unwrap());
    let t1 = text(&hid, 1, &gh, "remove_device", 0, &b.id(), &a.id(), 400);
    let e = rec.apply(&b.sign(&t1), NOW).unwrap_err();
    assert!(e.contains("final here"), "{e}");
    let r = rec.resolve().unwrap().unwrap();
    assert_eq!(r.head(), statement_hash(&s2));
    assert!(r.state.devices.contains_key(&a.id()) && r.state.devices.contains_key(&c.id()));
    assert!(!r.state.devices.contains_key(&b.id()));
    let msg = "any approval text";
    assert!(rec.verify_approval(&b.id(), r.head(), msg, &b.signature(msg)).is_err());
    rec.verify_approval(&a.id(), r.head(), msg, &a.signature(msg)).unwrap();
}

// When the thief's removal reached the vault first, the recovery phrase takes
// the record back: a root statement may branch from anywhere and beats.
#[test]
fn the_recovery_phrase_undoes_a_thief_who_was_first() {
    let (root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let t1 = text(&hid, 1, &gh, "remove_device", 0, &b.id(), &a.id(), 10);
    assert!(rec.apply(&b.sign(&t1), NOW).unwrap());
    let own = text(&hid, 1, &gh, "remove_device", 0, &a.id(), &b.id(), 11);
    assert!(rec.apply(&a.sign(&own), NOW).unwrap_err().contains("final here"));
    // Days later, from the genesis.
    let back = text(&hid, 1, &gh, "remove_device", 0, "root", &b.id(), 30 * FORK_WINDOW_SECS + 12);
    assert!(rec.apply(&root.sign(&back), NOW + 30 * FORK_WINDOW_SECS).unwrap());
    let r = rec.resolve().unwrap().unwrap();
    assert_eq!(r.head(), statement_hash(&back));
    assert!(r.state.devices.contains_key(&a.id()) && !r.state.devices.contains_key(&b.id()));
}

// A phone branches only from recent history; it may always build on the head.
#[test]
fn a_phone_branches_only_from_the_last_day() {
    let (_root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let c = Phone::new();
    let s1 = text(&hid, 1, &gh, "add_device", 0, &a.id(), &c.body(), 10);
    assert!(rec.apply(&a.sign(&s1), NOW).unwrap());
    let later = NOW + FORK_WINDOW_SECS + 1;
    let d = Phone::new();
    let fork = text(&hid, 1, &gh, "add_device", 0, &b.id(), &d.body(), 20);
    let e = rec.apply(&b.sign(&fork), later).unwrap_err();
    assert!(e.contains("last day"), "{e}");
    // Within the day, the same branch is taken (and the branch rules decide).
    let mut fresh = rec.clone();
    assert!(fresh.apply(&b.sign(&fork), NOW + FORK_WINDOW_SECS).unwrap());
    // On the head, any time.
    let on_head = text(&hid, 2, &statement_hash(&s1), "add_device", 0, &b.id(), &d.body(), 20);
    assert!(rec.apply(&b.sign(&on_head), later).unwrap());
}

// Security review 2026-11-30, finding 2: a stolen phone tries to fill the
// record. It spends its own quota only; the owner's removal and the recovery
// phrase still go through.
#[test]
fn sec_a_stolen_phone_cannot_fill_the_record() {
    let (root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let (mut prev, mut seq, mut signed) = (gh.clone(), 1u64, 0usize);
    let refused = loop {
        let p = Phone::new();
        let s = text(&hid, seq, &prev, "add_device", 0, &b.id(), &p.body(), 100 + seq);
        if let Err(e) = rec.apply(&b.sign(&s), NOW) {
            break e;
        }
        (prev, seq, signed) = (statement_hash(&s), seq + 1, signed + 1);
        let r = text(&hid, seq, &prev, "remove_device", 0, &b.id(), &p.id(), 100 + seq);
        if let Err(e) = rec.apply(&b.sign(&r), NOW) {
            break e;
        }
        (prev, seq, signed) = (statement_hash(&r), seq + 1, signed + 1);
    };
    assert_eq!(signed, MAX_DEVICE_STATEMENTS);
    assert!(refused.contains("as many statements"), "{refused}");
    let rm = text(&hid, seq, &prev, "remove_device", 0, &a.id(), &b.id(), 99_999);
    assert!(rec.apply(&a.sign(&rm), NOW).unwrap());
    assert!(!rec.resolve().unwrap().unwrap().state.devices.contains_key(&b.id()));
    let mv = text(&hid, seq + 1, &statement_hash(&rm), "remove_device", 0, "root", &a.id(), 500);
    assert!(rec.apply(&root.sign(&mv), NOW).unwrap());
}

// The record's cap counts phone-signed additions only: phones that each add
// the next fill it, and then the owner's removal and the recovery phrase are
// still taken.
#[test]
fn a_full_record_still_takes_removals_and_the_recovery_phrase() {
    let (root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let (mut prev, mut seq, mut signer) = (gh.clone(), 1u64, b);
    let refused = loop {
        let p = Phone::new();
        let s = text(&hid, seq, &prev, "add_device", 0, &signer.id(), &p.body(), seq);
        if let Err(e) = rec.apply(&signer.sign(&s), NOW) {
            break e;
        }
        (prev, seq, signer) = (statement_hash(&s), seq + 1, p);
    };
    assert!(refused.contains("too many statements"), "{refused}");
    assert_eq!(seq - 1, MAX_STATEMENTS as u64);
    let rm = text(&hid, seq, &prev, "remove_device", 0, &a.id(), &signer.id(), 99_999);
    assert!(rec.apply(&a.sign(&rm), NOW).unwrap());
    let r = text(&hid, seq + 1, &statement_hash(&rm), "remove_device", 0, "root", &a.id(), 500);
    assert!(rec.apply(&root.sign(&r), NOW).unwrap());
}

// Wallet's review 2026-12-01: root statements reach a vault whenever the
// record is next carried there. A removal signed by the root weeks ago is
// taken, and wins over the phones' line, when it finally arrives.
#[test]
fn a_root_statement_delivered_late_is_taken() {
    let (root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let by_phone = text(&hid, 1, &gh, "add_device", 0, &a.id(), &Phone::new().body(), 10);
    assert!(rec.apply(&a.sign(&by_phone), NOW).unwrap());
    let removal = text(&hid, 1, &gh, "remove_device", 0, "root", &a.id(), 5);
    assert!(rec.apply(&root.sign(&removal), NOW + 30 * FORK_WINDOW_SECS).unwrap());
    let r = rec.resolve().unwrap().unwrap();
    assert_eq!(r.head(), statement_hash(&removal));
    assert!(r.state.devices.contains_key(&b.id()) && !r.state.devices.contains_key(&a.id()));
}

// Wallet's rule 2026-12-01: a removed phone is never added back on its line.
#[test]
fn a_removed_phone_is_never_added_back() {
    let (_root, a, b, mut rec, gh) = holder();
    let hid = rec.holder_id.clone();
    let rm = text(&hid, 1, &gh, "remove_device", 0, &a.id(), &b.id(), 10);
    assert!(rec.apply(&a.sign(&rm), NOW).unwrap());
    let back = text(&hid, 2, &statement_hash(&rm), "add_device", 0, &a.id(), &b.body(), 20);
    let e = rec.apply(&a.sign(&back), NOW).unwrap_err();
    assert!(e.contains("never added back"), "{e}");
}
