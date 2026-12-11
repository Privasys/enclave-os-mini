// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Reading a vault key's policy for two questions, with no other dependency
//! than serde_json so the rules are tested on the host:
//!
//! - may a person export the key (OID 6.2)?
//! - does a narrowed policy still let this enclave read its own key?

use serde_json::Value;

/// Whether a key policy lets a PERSON export the key: a rule granting
/// `ExportKey` to the owner, a manager or an auditor. `ExportKey` for `AnyTee`
/// or a `Tee` (the app reading its own key) does not count.
pub fn person_may_export(policy: &Value) -> bool {
    let Some(rules) = policy.get("operations").and_then(|o| o.as_array()) else {
        return false;
    };
    rules.iter().any(|r| {
        let exports = r
            .get("ops")
            .and_then(|o| o.as_array())
            .is_some_and(|ops| ops.iter().any(|op| op.as_str() == Some("ExportKey")));
        let person = r.get("principals").and_then(|p| p.as_array()).is_some_and(|ps| {
            ps.iter().any(|p| {
                p.as_str() == Some("Owner") || p.get("Manager").is_some() || p.get("Auditor").is_some()
            })
        });
        exports && person
    })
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

    #[test]
    fn a_person_export_rule_is_seen() {
        let only_tee = json!([{"ops": ["ExportKey"], "principals": ["AnyTee"], "requires": []}]);
        assert!(!person_may_export(&policy(only_tee, "aa")));
        let owner = json!([{"ops": ["ExportKey"], "principals": ["AnyTee"]}, {"ops": ["ExportKey"], "principals": ["Owner"]}]);
        assert!(person_may_export(&policy(owner, "aa")));
        let role = json!([{"ops": ["ExportKey"], "principals": ["Owner", {"Manager": 1}]}]);
        assert!(person_may_export(&policy(role, "aa")));
        let auditor = json!([{"ops": ["ExportKey", "Sign"], "principals": [{"Auditor": 0}]}]);
        assert!(person_may_export(&policy(auditor, "aa")));
        let promote = json!([{"ops": ["PromoteProfile"], "principals": ["Owner"]}]);
        assert!(!person_may_export(&policy(promote, "aa")));
        let tee_only = json!([{"ops": ["ExportKey"], "principals": [{"Tee": 0}]}]);
        assert!(!person_may_export(&policy(tee_only, "aa")));
        assert!(!person_may_export(&json!({})));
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
