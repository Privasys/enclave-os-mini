// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Reading a vault key's policy for two questions, with no other dependency
//! than serde_json so the rules are tested on the host:
//!
//! - may a person export the key (OID 6.2), and is every enclave that may
//!   export it this app's own?
//! - does a narrowed policy still let this enclave read its own key?

use serde_json::Value;

/// The app-id OID a TEE profile pins (Workload App ID, scheme v2).
pub const OID_WORKLOAD_APP_ID: &str = "1.3.6.1.4.1.65230.4.1";

/// Who may export the key, for OID 6.2: `Ok(true)` when a person (the
/// owner, a manager or an auditor) holds `ExportKey`, `Ok(false)` when only
/// enclaves do. Every enclave that may export must be THIS app's: WASM apps
/// share their runtime's MRENCLAVE, so a TEE profile that does not require
/// OID 4.1 equal to `app_id_hex` admits other apps, and the answer would mislead.
/// Such a policy, or a principal this does not know, is an error, so 6.2 is
/// left out rather than published as "not exportable".
pub fn key_exportable(policy: &Value, app_id_hex: &str) -> Result<bool, String> {
    let tees = policy
        .get("principals")
        .and_then(|p| p.get("tees"))
        .and_then(|t| t.as_array())
        .cloned()
        .unwrap_or_default();
    let pinned = |tee: &Value| -> bool {
        tee.get("Tee")
            .and_then(|t| t.get("required_oids"))
            .and_then(|o| o.as_array())
            .is_some_and(|oids| {
                oids.iter().any(|o| {
                    o.get("oid").and_then(|v| v.as_str()) == Some(OID_WORKLOAD_APP_ID)
                        && o.get("value")
                            .and_then(|v| v.as_str())
                            .is_some_and(|v| v.eq_ignore_ascii_case(app_id_hex))
                })
            })
    };
    let Some(rules) = policy.get("operations").and_then(|o| o.as_array()) else {
        return Err("vaultkey: the key policy has no rules".into());
    };
    let mut person = false;
    for rule in rules {
        let exports = rule
            .get("ops")
            .and_then(|o| o.as_array())
            .is_some_and(|ops| ops.iter().any(|op| op.as_str() == Some("ExportKey")));
        if !exports {
            continue;
        }
        let principals = rule
            .get("principals")
            .and_then(|p| p.as_array())
            .ok_or("vaultkey: an ExportKey rule has no principals")?;
        for p in principals {
            if p.as_str() == Some("Owner") || p.get("Manager").is_some() || p.get("Auditor").is_some() {
                person = true;
            } else if p.as_str() == Some("AnyTee") {
                if tees.is_empty() || !tees.iter().all(pinned) {
                    return Err("vaultkey: an enclave that is not this app's may export the key".into());
                }
            } else if let Some(i) = p.get("Tee").and_then(|i| i.as_u64()) {
                if !tees.get(i as usize).is_some_and(pinned) {
                    return Err("vaultkey: an enclave that is not this app's may export the key".into());
                }
            } else {
                return Err("vaultkey: an ExportKey rule names a principal this build does not know".into());
            }
        }
    }
    Ok(person)
}

/// Before a narrowed renewal: the new policy must keep rule 0 (`ExportKey` for
/// `AnyTee`, with no conditions) and still accept this enclave's own
/// MRENCLAVE, or the app would lock itself out of its key. The vault checks
/// that the policy narrows the carried one; this checks it is not narrowed
/// past the app itself.
pub fn check_narrowed_policy(policy: &Value, own_mrenclave: &[u8]) -> Result<(), String> {
    let keeps_rule0 = policy.get("operations").and_then(|o| o.as_array()).is_some_and(|rules| {
        rules.iter().any(|r| {
            r.get("ops") == Some(&serde_json::json!(["ExportKey"]))
                && r.get("principals") == Some(&serde_json::json!(["AnyTee"]))
                && r.get("requires").map_or(true, |q| q.as_array().is_some_and(|a| a.is_empty()))
        })
    });
    if !keeps_rule0 {
        return Err("vaultkey: narrow: the new policy drops the app's own ExportKey rule".into());
    }
    let accepts = policy
        .get("principals")
        .and_then(|p| p.get("tees"))
        .and_then(|t| t.as_array())
        .is_some_and(|tees| {
            tees.iter().any(|tee| {
                tee.get("Tee")
                    .and_then(|t| t.get("measurements"))
                    .and_then(|m| m.as_array())
                    .is_some_and(|ms| {
                        ms.iter().any(|m| {
                            m.get("Mrenclave")
                                .and_then(|v| v.as_str())
                                .and_then(hex)
                                .is_some_and(|b| b == own_mrenclave)
                        })
                    })
            })
        });
    if !accepts {
        return Err("vaultkey: narrow: the new policy does not accept this enclave's measurement".into());
    }
    Ok(())
}

fn hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(rules: Value, mrenclave: &str) -> Value {
        json!({
            "version": 1,
            "principals": {"owner": {"Oidc": {"issuer": "", "sub": "o"}},
                "managers": [], "auditors": [],
                "tees": [{"Tee": {"name": "x", "measurements": [{"Mrenclave": mrenclave}], "attestation_servers": []}}]},
            "operations": rules
        })
    }

    fn app_policy(rules: Value, tees: Value) -> Value {
        json!({"principals": {"owner": {}, "tees": tees}, "operations": rules})
    }

    fn tee(app: Option<&str>) -> Value {
        let oids: Vec<Value> = app
            .map(|a| vec![json!({"oid": OID_WORKLOAD_APP_ID, "value": a})])
            .unwrap_or_default();
        json!({"Tee": {"name": "x", "measurements": [{"Mrenclave": "ab"}], "required_oids": oids}})
    }

    #[test]
    fn every_exporting_enclave_must_be_this_apps() {
        let mine = "0011aabb";
        let rule0 = json!([{"ops": ["ExportKey"], "principals": ["AnyTee"]}]);
        let with_owner = json!([{"ops": ["ExportKey"], "principals": ["AnyTee"]}, {"ops": ["ExportKey"], "principals": ["Owner"]}]);
        // This app's enclave only: not exportable by a person; and with the
        // owner's rule: exportable. The app id is compared case-insensitively.
        assert_eq!(key_exportable(&app_policy(rule0.clone(), json!([tee(Some("0011AABB"))])), mine), Ok(false));
        assert_eq!(key_exportable(&app_policy(with_owner, json!([tee(Some(mine))])), mine), Ok(true));
        // Another app's enclave, one pinned to the MRENCLAVE only, and AnyTee
        // beside a foreign enclave: errors, so 6.2 is left out.
        assert!(key_exportable(&app_policy(rule0.clone(), json!([tee(Some("ffff"))])), mine).is_err());
        assert!(key_exportable(&app_policy(rule0.clone(), json!([tee(None)])), mine).is_err());
        assert!(key_exportable(&app_policy(rule0.clone(), json!([tee(Some(mine)), tee(Some("ffff"))])), mine).is_err());
        let by_index = json!([{"ops": ["ExportKey"], "principals": [{"Tee": 1}]}]);
        assert_eq!(key_exportable(&app_policy(by_index.clone(), json!([tee(Some("ffff")), tee(Some(mine))])), mine), Ok(false));
        assert!(key_exportable(&app_policy(by_index, json!([tee(Some(mine)), tee(Some("ffff"))])), mine).is_err());
        let unknown = json!([{"ops": ["ExportKey"], "principals": [{"Holder": 0}]}]);
        assert!(key_exportable(&app_policy(unknown, json!([tee(Some(mine))])), mine).is_err());
    }

    #[test]
    fn a_narrowed_policy_must_keep_the_app_able_to_read_its_key() {
        let mr = [0xabu8; 32];
        let ok = json!([{"ops": ["ExportKey"], "principals": ["AnyTee"]}]);
        assert!(check_narrowed_policy(&policy(ok.clone(), &"ab".repeat(32)), &mr).is_ok());
        // Upper-case hex is the same measurement.
        assert!(check_narrowed_policy(&policy(ok.clone(), &"AB".repeat(32)), &mr).is_ok());
        let no_rule0 = json!([{"ops": ["ExportKey"], "principals": ["Owner"]}]);
        assert!(check_narrowed_policy(&policy(no_rule0, &"ab".repeat(32)), &mr).is_err());
        let conditioned = json!([{"ops": ["ExportKey"], "principals": ["AnyTee"], "requires": [{"OidcStepUp": {}}]}]);
        assert!(check_narrowed_policy(&policy(conditioned, &"ab".repeat(32)), &mr).is_err());
        assert!(check_narrowed_policy(&policy(ok, &"cd".repeat(32)), &mr).is_err());
    }
}
