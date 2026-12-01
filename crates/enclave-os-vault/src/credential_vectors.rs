// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Pinned credential vectors (wire formats §15.4, §15.5): written from the
//! vault's own code to `testdata/credential_vectors.json`, and replayed, so the
//! approval page, the CLI and other clients can check what they build. Test
//! keys only, published on purpose. Signatures are deterministic (RFC 6979).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use serde_json::{json, Value};

use crate::approvals::{cose_key, enrol_text, verify_assertion};
use crate::types::{CredentialPrincipal, WebAuthnAssertion};

const RP: &str = crate::approvals::APPROVAL_RP_ID;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32].into()).unwrap()
}

fn cose_b64(k: &SigningKey) -> String {
    let p = k.verifying_key().to_encoded_point(false);
    let p = p.as_bytes();
    let mut b = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    b.extend_from_slice(&p[1..33]);
    b.extend_from_slice(&[0x22, 0x58, 0x20]);
    b.extend_from_slice(&p[33..65]);
    URL_SAFE_NO_PAD.encode(b)
}

fn principal() -> CredentialPrincipal {
    CredentialPrincipal {
        credential_id: URL_SAFE_NO_PAD.encode(b"test-credential-1"),
        public_key: cose_b64(&key()),
        label: "Test security key".into(),
        enrolled_by: None,
    }
}

/// The key signs `authenticator_data || H(signed)` under `rp`.
fn assertion_by(rp: &str, signed_bytes: &[u8], flags: u8) -> WebAuthnAssertion {
    let mut ad = crate::sha256(rp.as_bytes()).to_vec();
    ad.push(flags);
    ad.extend_from_slice(&[0, 0, 0, 1]);
    let mut signed = ad.clone();
    signed.extend_from_slice(&crate::sha256(signed_bytes));
    let sig: DerSignature = key().sign(&signed);
    WebAuthnAssertion {
        authenticator_data: URL_SAFE_NO_PAD.encode(ad),
        signature: URL_SAFE_NO_PAD.encode(sig.as_bytes()),
    }
}

fn assertion(text: &str, flags: u8) -> WebAuthnAssertion {
    assertion_by(RP, text.as_bytes(), flags)
}

/// What a browser would get the key to sign for a web page: its client data
/// JSON, whose challenge is `b64u(H(text))`. Never a vault approval.
fn from_a_browser(text: &str) -> WebAuthnAssertion {
    let challenge = URL_SAFE_NO_PAD.encode(crate::sha256(text.as_bytes()));
    let cd = format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://privasys.id","crossOrigin":false}}"#);
    assertion_by("privasys.id", cd.as_bytes(), 0x05)
}

fn case(name: &str, text: &str, a: WebAuthnAssertion, expect: &str, error_contains: &str) -> Value {
    json!({"name": name, "text": text, "assertion": a, "expect": expect, "error_contains": error_contains})
}

fn compute() -> Value {
    let p = principal();
    let members = vec!["1".repeat(64), "2".repeat(64)];
    let approver = format!("credential:{}", p.credential_id);
    let nonce = URL_SAFE_NO_PAD.encode([9u8; 16]);
    let exp = 1_764_000_600u64;
    let approval = crate::v2::binding_v2_text(&members, "delete", "users/test-subject-1/credential-vector", "-", 3, &approver, "-", &nonce, exp);
    let enrol = enrol_text("users/test-subject-1/credential-vector", &"a".repeat(64));
    json!({
        "about": "Pinned credential vectors (wire formats §15.4, §15.5). The key is registered to the relying party privasys-vault: and signs authenticator_data || SHA-256(text), with the text handed to it as the client data hash over CTAP or the platform API; no browser is involved. Test key only, published on purpose: P-256 scalar 0x07 repeated, deterministic ECDSA (RFC 6979).",
        "credential": p,
        "approval_binding": {"members": members, "op": "delete", "handle": "users/test-subject-1/credential-vector",
            "target": "-", "policy_version": 3, "approver": approver, "holder_head": "-", "nonce": nonce, "exp": exp, "text": approval},
        "enrolment_text": enrol,
        "cases": [
            case("an approval", &approval, assertion(&approval, 0x05), "accepted", ""),
            case("an enrolment", &enrol, assertion(&enrol, 0x05), "accepted", ""),
            case("a browser sign-in over the same text", &approval, from_a_browser(&approval), "refused", "relying party"),
            case("client data JSON signed under the vault relying party", &approval, assertion_by(RP, format!(r#"{{"type":"webauthn.get","challenge":"{}"}}"#, URL_SAFE_NO_PAD.encode(crate::sha256(approval.as_bytes()))).as_bytes(), 0x05), "refused", "does not verify"),
            case("under a web domain", &approval, assertion_by("approve.privasys.id", approval.as_bytes(), 0x05), "refused", "relying party"),
            case("without user verification", &approval, assertion(&approval, 0x01), "refused", "UV"),
            case("over another text", &approval, assertion(&enrol, 0x05), "refused", "does not verify"),
        ],
    })
}

#[test]
#[ignore]
fn write_credential_vectors() {
    let v = serde_json::to_string_pretty(&compute()).unwrap();
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/credential_vectors.json"), v + "\n").unwrap();
}

#[test]
fn the_published_credential_vectors_hold() {
    let v: Value = serde_json::from_str(include_str!("../testdata/credential_vectors.json")).unwrap();
    assert_eq!(v, compute(), "the vectors are what the code writes");
    let p: CredentialPrincipal = serde_json::from_value(v["credential"].clone()).unwrap();
    cose_key(&p.public_key).unwrap();
    let b = &v["approval_binding"];
    let members: Vec<String> = serde_json::from_value(b["members"].clone()).unwrap();
    assert_eq!(
        crate::v2::binding_v2_text(&members, b["op"].as_str().unwrap(), b["handle"].as_str().unwrap(), b["target"].as_str().unwrap(),
            b["policy_version"].as_u64().unwrap() as u32, b["approver"].as_str().unwrap(), b["holder_head"].as_str().unwrap(),
            b["nonce"].as_str().unwrap(), b["exp"].as_u64().unwrap()),
        b["text"].as_str().unwrap()
    );
    for c in v["cases"].as_array().unwrap() {
        let a: WebAuthnAssertion = serde_json::from_value(c["assertion"].clone()).unwrap();
        let r = verify_assertion(&p, &a, c["text"].as_str().unwrap());
        match (c["expect"].as_str().unwrap(), r) {
            ("accepted", Ok(())) => {}
            ("refused", Err(e)) => assert!(e.contains(c["error_contains"].as_str().unwrap()), "{}: {e}", c["name"]),
            (x, r) => panic!("{}: expected {x}, got {r:?}", c["name"]),
        }
    }
}

#[test]
fn a_policy_with_providers_and_credentials_keeps_its_stored_form() {
    let raw = json!({
        "version": 1,
        "principals": {
            "owner": {"Oidc": {"issuer": "", "sub": "person-1", "required_roles": [], "provider": 0}},
            "managers": [{"Credential": principal()}], "auditors": [], "tees": []
        },
        "operations": [{"ops": ["DeleteKey", "UpdatePolicy"], "principals": ["Owner"],
            "requires": [{"Approvals": {"from": [{"Manager": 0}], "min_distinct": 1, "distinct_from_proposer": false}}]}],
        "providers": [{"iss": "https://login.microsoftonline.com/t/v2.0", "aud": "client-1", "subject_claim": "oid"}]
    });
    let c = crate::v2::canonical_policy(&raw.to_string()).unwrap();
    let stored = serde_json::to_string(&c.policy).unwrap();
    crate::v2::check_sent_in_stored_form(&stored).unwrap();
    assert_eq!(crate::v2::canonical_policy(&stored).unwrap().pd, crate::v2::stored_policy_digest(&c.policy).unwrap());
    // An unknown field inside a provider or a credential is refused.
    let mut bad = raw.clone();
    bad["providers"][0]["extra"] = json!(1);
    assert!(crate::v2::canonical_policy(&bad.to_string()).is_err());
    let mut bad = raw;
    bad["principals"]["managers"][0]["Credential"]["extra"] = json!(1);
    assert!(crate::v2::canonical_policy(&bad.to_string()).is_err());
}
