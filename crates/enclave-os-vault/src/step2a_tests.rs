// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Step 2a (wire formats §15): providers on a key, relayed and credential
//! approvals, enrolment, listing. Runs inside `tombstone_tests`, on its
//! in-memory host.

use super::*;
use crate::providers::test_tokens;
use crate::types::{ApprovalEntry, ApprovalProof, BindingV2Request, CredentialProof, Enrolment, WebAuthnAssertion};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::json;

const ENTRA: &str = "https://login.microsoftonline.com/tenant-1/v2.0";
const RP: &str = "approve.privasys.id";
const ORIGIN: &str = "https://approve.privasys.id";

pub(crate) struct TestCredential {
    pub key: EcdsaKeyPair,
    pub id: String,
}

pub(crate) fn credential() -> TestCredential {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let id = URL_SAFE_NO_PAD.encode(&key.public_key().as_ref()[1..17]);
    TestCredential { key, id }
}

/// The COSE (ES256) form of a P-256 public key.
pub(crate) fn cose(c: &TestCredential) -> String {
    let p = c.key.public_key().as_ref();
    let mut b = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    b.extend_from_slice(&p[1..33]);
    b.extend_from_slice(&[0x22, 0x58, 0x20]);
    b.extend_from_slice(&p[33..65]);
    URL_SAFE_NO_PAD.encode(b)
}

pub(crate) fn credential_principal(c: &TestCredential) -> serde_json::Value {
    json!({"Credential": {"credential_id": c.id, "public_key": cose(c), "rp_id": RP, "origins": [ORIGIN]}})
}

/// An assertion over `text`, with knobs to break each part.
pub(crate) struct Knobs {
    pub kind: &'static str,
    pub origin: &'static str,
    pub rp: &'static str,
    pub flags: u8,
    pub cross_origin: bool,
}

pub(crate) const GOOD: Knobs = Knobs { kind: "webauthn.get", origin: ORIGIN, rp: RP, flags: 0x05, cross_origin: false };

pub(crate) fn assert_over(c: &TestCredential, text: &str, k: &Knobs) -> WebAuthnAssertion {
    let challenge = URL_SAFE_NO_PAD.encode(crate::sha256(text.as_bytes()));
    let mut cd = json!({"type": k.kind, "challenge": challenge, "origin": k.origin});
    if k.cross_origin {
        cd["crossOrigin"] = json!(true);
    }
    let cd = serde_json::to_vec(&cd).unwrap();
    let mut ad = crate::sha256(k.rp.as_bytes()).to_vec();
    ad.push(k.flags);
    ad.extend_from_slice(&[0, 0, 0, 0]);
    let mut signed = ad.clone();
    signed.extend_from_slice(&crate::sha256(&cd));
    let rng = ring::rand::SystemRandom::new();
    let sig = c.key.sign(&rng, &signed).unwrap();
    WebAuthnAssertion {
        authenticator_data: URL_SAFE_NO_PAD.encode(ad),
        client_data_json: URL_SAFE_NO_PAD.encode(cd),
        signature: URL_SAFE_NO_PAD.encode(sig.as_ref()),
    }
}

fn entra_provider() -> serde_json::Value {
    json!({"iss": ENTRA, "aud": "client-1", "subject_claim": "oid", "roles_claim": "roles"})
}

/// A token the test stand-in accepts for the Entra provider.
fn entra_token(oid: &str) -> String {
    test_tokens::issue(json!({"iss": ENTRA, "aud": "client-1", "oid": oid, "sub": "pairwise", "exp": NOW + 600, "iat": NOW}))
}

fn bearer_ctx(token: &str) -> RequestContext {
    RequestContext {
        peer_cert_der: None,
        peer_evidence: None,
        attestation: "none".into(),
        oidc_claims: None,
        fido2_user: None,
        app_name: None,
        bearer: Some(token.to_string()),
    }
}

/// A key owned by an Entra person whose delete and rule changes need a pinned
/// credential's approval.
fn entra_policy(c: &TestCredential) -> KeyPolicy {
    serde_json::from_value(json!({
        "version": 1,
        "principals": {
            "owner": {"Oidc": {"issuer": "", "sub": "person-1", "required_roles": [], "provider": 0}},
            "managers": [credential_principal(c)], "auditors": [], "tees": []
        },
        "operations": [{"ops": ["DeleteKey", "UpdatePolicy", "ExportKey", "PromoteProfile"], "principals": ["Owner"],
            "requires": [{"Approvals": {"from": [{"Manager": 0}], "min_distinct": 1, "distinct_from_proposer": false}}]}],
        "providers": [entra_provider()]
    }))
    .unwrap()
}

fn put_policy(handle: &str, policy: KeyPolicy) {
    put_key(handle);
    let store = kv().unwrap().lock().unwrap();
    let mut r: KeyRecord = serde_json::from_slice(&store.get(&record_key(handle)).unwrap().unwrap()).unwrap();
    if let Some(id) = owner_index_id(&policy) {
        add_to_owner_index(&store, &id, handle).unwrap();
    }
    r.policy = policy;
    store.put(&record_key(handle), &serde_json::to_vec(&r).unwrap()).unwrap();
}

fn credential_delete(handle: &str, c: &TestCredential, nonce_byte: u8, k: &Knobs) -> BindingV2Request {
    let (_, me, _) = v2::own_identity().unwrap();
    let nonce = URL_SAFE_NO_PAD.encode([nonce_byte; 16]);
    let exp = NOW + 300;
    let approver = format!("credential:{}", c.id);
    let text = v2::binding_v2_text(&[me.clone()], "delete", handle, "-", 1, &approver, "-", &nonce, exp);
    BindingV2Request {
        members: vec![me],
        replaced_pd: None,
        approvals: vec![ApprovalEntry {
            approver: PrincipalRef::Manager(0),
            proof: ApprovalProof::Credential(CredentialProof {
                credential_id: c.id.clone(),
                nonce,
                exp,
                assertion: assert_over(c, &text, k),
            }),
        }],
        enrolments: Vec::new(),
    }
}

#[test]
fn an_entra_owner_deletes_with_a_pinned_security_key() {
    init();
    let c = credential();
    let key = "users/entra/k1";
    put_policy(key, entra_policy(&c));
    let owner = bearer_ctx(&entra_token("person-1"));
    // The owner's token alone: refused.
    let e = err(handle_delete(key, None, None, &owner));
    assert!(e.contains("Approvals"), "{e}");
    // The default provider's subject string is not this owner.
    let e = err(handle_delete(key, Some(credential_delete(key, &c, 1, &GOOD)), None, &ctx("person-1")));
    assert!(e.contains("not in policy.principals"), "{e}");
    // Another person of the same tenant: not the owner.
    let e = err(handle_delete(key, Some(credential_delete(key, &c, 2, &GOOD)), None, &bearer_ctx(&entra_token("person-2"))));
    assert!(e.contains("not in policy.principals"), "{e}");
    // The owner with the key's approval: deleted.
    assert!(matches!(handle_delete(key, Some(credential_delete(key, &c, 3, &GOOD)), None, &owner), VaultResponse::KeyDeleted));
    assert!(raw_record(key).is_none());
}

#[test]
fn a_credential_approval_is_checked_part_by_part() {
    init();
    let c = credential();
    let mut other = credential();
    let key = "users/entra/k2";
    put_policy(key, entra_policy(&c));
    let owner = bearer_ctx(&entra_token("person-1"));
    let refused = |b: BindingV2Request| err(handle_delete(key, Some(b), None, &owner));
    let cases: [(Knobs, &str); 6] = [
        (Knobs { kind: "webauthn.create", ..GOOD }, "webauthn.get"),
        (Knobs { origin: "https://privasys.id", ..GOOD }, "origin"),
        (Knobs { rp: "privasys.id", ..GOOD }, "relying party"),
        (Knobs { flags: 0x01, ..GOOD }, "UV"),
        (Knobs { flags: 0x04, ..GOOD }, "UP"),
        (Knobs { cross_origin: true, ..GOOD }, "cross-origin"),
    ];
    for (i, (k, why)) in cases.iter().enumerate() {
        let e = refused(credential_delete(key, &c, 10 + i as u8, k));
        assert!(e.contains(why), "{why}: {e}");
    }
    // Signed by another key under this credential's id.
    other.id = c.id.clone();
    let forged = credential_delete(key, &other, 20, &GOOD);
    assert!(refused(forged).contains("does not verify"));
    // Signed for another key handle.
    let mut moved = credential_delete(key, &c, 21, &GOOD);
    moved.approvals = credential_delete("users/entra/elsewhere", &c, 21, &GOOD).approvals;
    assert!(refused(moved).contains("challenge"));
    // Nothing was spent by the refusals, and a good approval is spent once.
    let good = credential_delete(key, &c, 22, &GOOD);
    assert!(raw_record(key).is_some());
    let binding = crate::policy::OpBinding {
        policy_version: 1,
        v2: Some(crate::policy::OpBindingV2::from_request("delete", Ok("-".into()), Some(good))),
    };
    let policy = entra_policy(&c);
    crate::approvals::check_approvals(&policy, &[PrincipalRef::Manager(0)], 1, false, key, Some(&binding), &owner, NOW).unwrap();
    let e = crate::approvals::check_approvals(&policy, &[PrincipalRef::Manager(0)], 1, false, key, Some(&binding), &owner, NOW)
        .unwrap_err();
    assert!(e.contains("already used"), "{e}");
}

/// A key owned at a binding provider (privasys.id as a provider of the key),
/// with a role-only approver slot at the same provider.
fn relayed_policy() -> KeyPolicy {
    serde_json::from_value(json!({
        "version": 1,
        "principals": {
            "owner": {"Oidc": {"issuer": "", "sub": "owner-1", "required_roles": [], "provider": 0}},
            "managers": [{"Oidc": {"issuer": "", "sub": "", "required_roles": ["approver"], "provider": 0}}],
            "auditors": [], "tees": []
        },
        "operations": [{"ops": ["DeleteKey", "UpdatePolicy"], "principals": ["Owner"],
            "requires": [{"Approvals": {"from": [{"Manager": 0}], "min_distinct": 1, "distinct_from_proposer": true}}]}],
        "providers": [{"iss": "https://idp.example", "aud": "vaults", "binds": true}]
    }))
    .unwrap()
}

fn idp_token(sub: &str, roles: &[&str], extra: serde_json::Value) -> String {
    let mut c = json!({"iss": "https://idp.example", "aud": "vaults", "sub": sub, "roles": roles, "exp": NOW + 300, "iat": NOW, "amr": ["webauthn"]});
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    test_tokens::issue(c)
}

fn relayed_delete(handle: &str, sub: &str, nonce_byte: u8, extra: serde_json::Value, op_for_hash: &str) -> BindingV2Request {
    let (_, me, _) = v2::own_identity().unwrap();
    let nonce = URL_SAFE_NO_PAD.encode([nonce_byte; 16]);
    let text = v2::binding_v2_text(&[me.clone()], op_for_hash, handle, "-", 1, &format!("oidc:0:{sub}"), "-", &nonce, NOW + 300);
    let mut claims = json!({"nonce": nonce, "vault_op": v2::vault_op_v2(&text)});
    for (k, v) in extra.as_object().unwrap() {
        claims[k] = v.clone();
    }
    BindingV2Request {
        members: vec![me],
        replaced_pd: None,
        approvals: vec![ApprovalEntry {
            approver: PrincipalRef::Manager(0),
            proof: ApprovalProof::Relayed { token: idp_token(sub, &["approver"], claims) },
        }],
        enrolments: Vec::new(),
    }
}

#[test]
fn a_relayed_approval_binds_the_operation_and_is_not_the_proposers() {
    init();
    let key = "users/relayed/k1";
    put_policy(key, relayed_policy());
    let owner = bearer_ctx(&idp_token("owner-1", &["approver"], json!({})));
    let refused = |b: BindingV2Request| err(handle_delete(key, Some(b), None, &owner));
    assert!(refused(relayed_delete(key, "bob", 1, json!({}), "export")).contains("vault_op"));
    assert!(refused(relayed_delete(key, "bob", 2, json!({"amr": ["pwd"]}), "delete")).contains("passkey"));
    assert!(refused(relayed_delete(key, "bob", 3, json!({"iat": NOW - 301}), "delete")).contains("older"));
    assert!(refused(relayed_delete(key, "bob", 4, json!({"roles": []}), "delete")).contains("not this approver"));
    // The owner approving their own proposal does not count here.
    assert!(refused(relayed_delete(key, "owner-1", 5, json!({}), "delete")).contains("proposer"));
    // Another approver: deleted.
    assert!(matches!(
        handle_delete(key, Some(relayed_delete(key, "bob", 6, json!({}), "delete")), None, &owner),
        VaultResponse::KeyDeleted
    ));
}

#[test]
fn policies_with_providers_are_checked_when_written() {
    init();
    let c = credential();
    let ok = entra_policy(&c);
    holder::check_policy(&ok).unwrap();
    v2::check_approval_by_default(&ok, true).unwrap();
    let refused = |f: &dyn Fn(&mut serde_json::Value), why: &str| {
        let mut v = serde_json::to_value(&ok).unwrap();
        f(&mut v);
        let p: KeyPolicy = serde_json::from_value(v).unwrap();
        let e = holder::check_policy(&p).unwrap_err();
        assert!(e.contains(why), "{why}: {e}");
    };
    // A non-binding provider's slot cannot consent.
    refused(
        &|v| {
            v["principals"]["managers"][0] = json!({"Oidc": {"issuer": "", "sub": "x", "required_roles": [], "provider": 0}});
        },
        "cannot consent",
    );
    refused(&|v| v["principals"]["owner"]["Oidc"]["provider"] = json!(3), "does not list");
    refused(&|v| v["principals"]["owner"]["Oidc"]["issuer"] = json!("https://privasys.id"), "names no issuer");
    refused(
        &|v| v["principals"]["owner"] = json!({"Oidc": {"issuer": "https://privasys.id", "sub": "a", "required_roles": []}}),
        "by index",
    );
    refused(
        &|v| {
            v["operations"][0]["requires"]
                .as_array_mut()
                .unwrap()
                .push(json!({"OidcStepUp": {"required_amr": ["webauthn"], "operation_bound": true, "fresh_for_seconds": 300, "binding": 2}}))
        },
        "not OidcStepUp",
    );
    refused(&|v| v["principals"]["owner"] = credential_principal(&c), "may not own");
    refused(
        &|v| {
            let m = v["principals"]["managers"][0].clone();
            v["principals"]["managers"].as_array_mut().unwrap().push(m);
        },
        "pinned twice",
    );
    refused(&|v| v["principals"]["managers"][0]["Credential"]["origins"] = json!(["http://x"]), "https");
    refused(&|v| v["principals"]["managers"][0]["Credential"]["public_key"] = json!("AAAA"), "COSE");
    // A rule-change rule without the pinned credential's approval.
    refused(
        &|v| {
            let mut ops = v["operations"][0].clone();
            ops["ops"] = json!(["UpdatePolicy"]);
            ops["requires"] = json!([]);
            v["operations"][0]["ops"] = json!(["DeleteKey"]);
            v["operations"].as_array_mut().unwrap().push(ops);
        },
        "must also approve rule changes",
    );
}

#[test]
fn a_provider_change_counts_as_an_owner_change_unless_it_appends() {
    let c = credential();
    let old = entra_policy(&c);
    let mut edited = old.clone();
    edited.providers[0].aud = "client-2".into();
    assert!(crate::policy::evaluate_policy_update(&old, &edited, CallerRole::Owner).unwrap_err().contains("Owner"));
    let mut appended = old.clone();
    appended.providers.push(serde_json::from_value(json!({"iss": "https://okta.example", "aud": "a"})).unwrap());
    // Default mutability lets the owner change the managers.
    crate::policy::evaluate_policy_update(&old, &appended, CallerRole::Owner).unwrap();
}

/// The rules change that pins a second credential, with its enrolment.
fn add_credential(old: &KeyPolicy, c2: &TestCredential, vouch: Option<String>, enrolled_by: bool) -> (KeyPolicy, String) {
    let mut v = serde_json::to_value(old).unwrap();
    let mut p = credential_principal(c2);
    if enrolled_by {
        p["Credential"]["enrolled_by"] = json!({"provider": 0, "sub": "officer-1"});
    }
    v["principals"]["managers"].as_array_mut().unwrap().push(p);
    v["operations"][0]["requires"]
        .as_array_mut()
        .unwrap()
        .push(json!({"Approvals": {"from": [{"Manager": 1}], "min_distinct": 1, "distinct_from_proposer": false}}));
    let new: KeyPolicy = serde_json::from_value(v).unwrap();
    let pd = v2::stored_policy_digest(&new).unwrap();
    let _ = vouch;
    (new, pd)
}

#[test]
fn a_new_credential_proves_it_is_held_and_can_be_vouched_for() {
    init();
    let c = credential();
    let c2 = credential();
    let old = entra_policy(&c);
    let handle = "users/entra/k3";
    let (new, pd) = add_credential(&old, &c2, None, false);
    assert_eq!(v2::approver_addition(&old, &new).unwrap(), vec![0]);
    let text = crate::approvals::enrol_text(handle, &pd);
    let enrol = |a: WebAuthnAssertion, vouch: Option<String>| Enrolment { approver: PrincipalRef::Manager(1), assertion: a, vouch_token: vouch };
    let check = |new: &KeyPolicy, es: &[Enrolment]| crate::approvals::check_enrolments(Some(&old), new, handle, &pd, es, NOW);
    // No enrolment: refused.
    assert!(check(&new, &[]).unwrap_err().contains("enrolment"));
    // Signed by the old credential, or over another text: refused.
    assert!(check(&new, &[enrol(assert_over(&c, &text, &GOOD), None)]).unwrap_err().contains("does not verify"));
    assert!(check(&new, &[enrol(assert_over(&c2, "other", &GOOD), None)]).unwrap_err().contains("challenge"));
    check(&new, &[enrol(assert_over(&c2, &text, &GOOD), None)]).unwrap();
    // Vouched for by the key's provider.
    let (vouched, vpd) = add_credential(&old, &c2, None, true);
    let vtext = crate::approvals::enrol_text(handle, &vpd);
    let vcheck = |es: &[Enrolment]| crate::approvals::check_enrolments(Some(&old), &vouched, handle, &vpd, es, NOW);
    assert!(vcheck(&[enrol(assert_over(&c2, &vtext, &GOOD), None)]).unwrap_err().contains("needs a token"));
    assert!(vcheck(&[enrol(assert_over(&c2, &vtext, &GOOD), Some(entra_token("someone")))])
        .unwrap_err()
        .contains("another subject"));
    vcheck(&[enrol(assert_over(&c2, &vtext, &GOOD), Some(entra_token("officer-1")))]).unwrap();
}

#[test]
fn an_entra_owner_lists_their_keys_and_only_theirs() {
    init();
    let c = credential();
    put_policy("users/entra/list-1", entra_policy(&c));
    let mut someone_else = entra_policy(&c);
    if let Principal::Oidc { sub, .. } = &mut someone_else.principals.owner {
        *sub = "person-9".into();
    }
    put_policy("users/entra/list-2", someone_else);
    let listed = |ctx: &RequestContext| match crate::read::handle_list(ctx) {
        VaultResponse::KeyList { keys } => keys.into_iter().map(|k| k.handle).collect::<Vec<_>>(),
        other => panic!("{}", serde_json::to_string(&other).unwrap()),
    };
    let mine = listed(&bearer_ctx(&entra_token("person-1")));
    assert!(mine.contains(&"users/entra/list-1".to_string()));
    assert!(!mine.contains(&"users/entra/list-2".to_string()));
    assert!(listed(&bearer_ctx(&entra_token("person-9"))).contains(&"users/entra/list-2".to_string()));
}
