// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! An app's F5 derivation key: the HMAC key whose handle is exactly
//! `apps.privasys.org/<32 lowercase hex>/f5/derive`. Its enclave could not
//! re-create it with the same material (it decides the keys the app
//! publishes), so it does not expire; its enclave may only move to new
//! releases of itself, and older releases are retired instead.

use crate::types::{AttestationProfile, KeyPolicy, KeyType, Principal, PrincipalRef};

/// Whether `handle` holds an app's F5 derivation key.
pub fn is_f5_derive_key(key_type: KeyType, handle: &str) -> bool {
    key_type == KeyType::HmacSha256Key && is_f5_derive_handle(handle)
}

fn is_f5_derive_handle(handle: &str) -> bool {
    let Some(rest) = handle.strip_prefix("apps.privasys.org/") else {
        return false;
    };
    let Some(id) = rest.strip_suffix("/f5/derive") else {
        return false;
    };
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether enclave `index` may be retired: it exists, it is not the last
/// one, and no rule names an enclave by index (they name AnyTee), so the
/// others keep their access.
pub fn check_retire(policy: &KeyPolicy, index: usize) -> Result<(), String> {
    let tees = &policy.principals.tees;
    if index >= tees.len() {
        return Err(format!("no enclave at index {index}"));
    }
    if tees.len() == 1 {
        return Err("the last enclave of a key is never retired".into());
    }
    if policy.operations.iter().any(|r| r.principals.iter().any(|p| matches!(p, PrincipalRef::Tee(_)))) {
        return Err("a key whose rules name an enclave by index cannot retire one".into());
    }
    Ok(())
}

/// The app image digest OID (4.2): the one required value a promote of an
/// F5 derivation key's enclave may change.
pub const APP_IMAGE_DIGEST_OID: &str = "1.3.6.1.4.1.65230.4.2";

/// A promote on an F5 derivation key may bring in a new release of the same
/// enclave and nothing else: a profile identical to the key's first enclave except
/// its measurements (a runtime roll) and the value of OID 4.2 (a new image).
/// The app id and every other required OID keep their values, and the
/// attestation servers and TCB rule stay as they are.
pub fn check_promote(tees: &[Principal], new: &AttestationProfile) -> Result<(), String> {
    let Some(Principal::Tee(first)) = tees.first() else {
        return Err("the key has no enclave to promote from".into());
    };
    let same = |a: &dyn erased::Ser, b: &dyn erased::Ser| a.json() == b.json();
    if !same(&first.attestation_servers, &new.attestation_servers) {
        return Err("a promote on an F5 derivation key keeps its attestation servers".into());
    }
    if !same(&first.acceptable_tcb_statuses, &new.acceptable_tcb_statuses) {
        return Err("a promote on an F5 derivation key keeps its TCB rule".into());
    }
    let mut old: Vec<(&str, &str)> = first.required_oids.iter().map(|r| (r.oid.as_str(), r.value.as_str())).collect();
    let mut cand: Vec<(&str, &str)> = new.required_oids.iter().map(|r| (r.oid.as_str(), r.value.as_str())).collect();
    old.sort();
    cand.sort();
    let old_oids: Vec<&str> = old.iter().map(|p| p.0).collect();
    let new_oids: Vec<&str> = cand.iter().map(|p| p.0).collect();
    if old_oids != new_oids {
        return Err("a promote on an F5 derivation key keeps exactly the same required OIDs".into());
    }
    for ((o, a), (_, b)) in old.iter().zip(cand.iter()) {
        if *o != APP_IMAGE_DIGEST_OID && a != b {
            return Err(format!("a promote on an F5 derivation key may change only OID {APP_IMAGE_DIGEST_OID}, not {o}"));
        }
    }
    Ok(())
}

mod erased {
    pub trait Ser {
        fn json(&self) -> String;
    }
    impl<T: serde::Serialize> Ser for T {
        fn json(&self) -> String {
            serde_json::to_string(self).unwrap_or_default()
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "304e0fe62f80473aa8c768916de8db65";

    fn policy(rule_principal: &str) -> KeyPolicy {
        let j = format!(r#"{{"version":1,"principals":{{"owner":{{"Oidc":{{"issuer":"https://privasys.id","sub":"o","required_roles":[]}}}},"managers":[],"auditors":[],"tees":[{{"Tee":{{"name":"av","measurements":[{{"Mrenclave":"ab"}}],"attestation_servers":[],"required_oids":[]}}}}]}},"operations":[{{"ops":["Mac","ExportKey"],"principals":[{rule_principal}],"requires":[]}}],"lifecycle":{{"ttl_seconds":7776000,"auto_migrate_to_next_attestation_profile":false}},"mutability":{{"owner_can":[],"manager_can":[],"immutable":["Operations","Mutability","Owner"]}}}}"#);
        serde_json::from_str(&j).unwrap()
    }

    fn profile(oids: &[(&str, &str)], server: &str) -> AttestationProfile {
        let o: Vec<String> = oids.iter().map(|(k, v)| format!(r#"{{"oid":"{k}","value":"{v}"}}"#)).collect();
        serde_json::from_str(&format!(
            r#"{{"name":"av","measurements":[{{"Mrenclave":"ab"}}],"attestation_servers":[{{"url":"{server}"}}],"required_oids":[{}]}}"#,
            o.join(",")
        ))
        .unwrap()
    }
    const APP: &str = "1.3.6.1.4.1.65230.4.1";

    #[test]
    fn a_promote_may_change_only_the_image_digest() {
        let first = profile(&[(APP, "aa"), (APP_IMAGE_DIGEST_OID, "d1")], "https://as");
        let tees = vec![Principal::Tee(first)];
        check_promote(&tees, &profile(&[(APP, "aa"), (APP_IMAGE_DIGEST_OID, "d2")], "https://as")).unwrap();
        // Another app id, a dropped or added OID, another server: refused.
        assert!(check_promote(&tees, &profile(&[(APP, "bb"), (APP_IMAGE_DIGEST_OID, "d2")], "https://as")).is_err());
        assert!(check_promote(&tees, &profile(&[(APP_IMAGE_DIGEST_OID, "d2")], "https://as")).is_err());
        assert!(check_promote(&tees, &profile(&[(APP, "aa"), (APP_IMAGE_DIGEST_OID, "d2"), ("1.2.3", "x")], "https://as")).is_err());
        assert!(check_promote(&tees, &profile(&[(APP, "aa"), (APP_IMAGE_DIGEST_OID, "d2")], "https://other")).is_err());
    }

    #[test]
    fn retire_keeps_at_least_one_enclave_and_needs_anytee_rules() {
        // A rule naming an enclave by index: retire refused.
        let mut p = policy(r#"{"Tee":0}"#);
        let second = p.principals.tees[0].clone();
        p.principals.tees.push(second);
        assert!(check_retire(&p, 0).is_err());
        // AnyTee rules: one of two retires, never the last, never out of range.
        let mut p = policy(r#""AnyTee""#);
        assert!(check_retire(&p, 0).unwrap_err().contains("last"));
        let second = p.principals.tees[0].clone();
        p.principals.tees.push(second);
        check_retire(&p, 0).unwrap();
        assert!(check_retire(&p, 2).is_err());
    }

    #[test]
    fn only_the_exact_f5_derive_handle_of_an_hmac_key_counts() {
        assert!(is_f5_derive_key(KeyType::HmacSha256Key, &format!("apps.privasys.org/{ID}/f5/derive")));
        // Another path containing "/f5/", another app id form, a suffix: not it.
        assert!(!is_f5_derive_key(KeyType::HmacSha256Key, &format!("apps.privasys.org/{ID}/data/f5/derive")));
        assert!(!is_f5_derive_key(KeyType::HmacSha256Key, &format!("apps.privasys.org/{ID}/f5/derive/v2")));
        assert!(!is_f5_derive_key(KeyType::HmacSha256Key, "apps.privasys.org/x/f5/derive"));
        assert!(!is_f5_derive_key(KeyType::HmacSha256Key, &format!("apps.privasys.org/{}/f5/derive", ID.to_uppercase())));
        assert!(!is_f5_derive_key(KeyType::HmacSha256Key, &format!("other.example/{ID}/f5/derive")));
        // Another key type at the exact handle: not it.
        assert!(!is_f5_derive_key(KeyType::RawShare, &format!("apps.privasys.org/{ID}/f5/derive")));
        assert!(!is_f5_derive_key(KeyType::Aes256GcmKey, &format!("apps.privasys.org/{ID}/f5/derive")));
        assert!(!is_f5_derive_key(KeyType::RawShare, &format!("apps.privasys.org/{ID}/storage-kek/v1")));
    }
}
