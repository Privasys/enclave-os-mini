// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Host-side tests of which verified platform tokens carry an app owner's
//! authority (crates/enclave-os-wasm owner_authz.rs). The wasm crate itself
//! builds only for SGX.

#[path = "../../../crates/enclave-os-wasm/src/owner_authz.rs"]
pub mod owner_authz;

#[cfg(test)]
mod tests {
    use super::owner_authz::*;

    const AUD: &str = "privasys-platform";
    const APP: &str = "00112233445566778899aabbccddeeff";

    fn role(r: &str) -> Vec<String> {
        vec![format!("{AUD}:app:{APP}:{r}")]
    }

    #[test]
    fn an_admin_token_is_refused_by_owner_functions_and_accepted_by_configure() {
        let admin = role("admin");
        assert_eq!(platform_grant(&admin, Some("s"), &[], AUD, Some(APP), Authority::Owner), None);
        assert_eq!(platform_grant(&admin, Some("s"), &[], AUD, Some(APP), Authority::OwnerOrAdmin), Some(Grant::Role));
    }

    #[test]
    fn an_owner_token_is_accepted_by_both() {
        let owner = role("owner");
        assert_eq!(platform_grant(&owner, Some("s"), &[], AUD, Some(APP), Authority::Owner), Some(Grant::Role));
        assert_eq!(platform_grant(&owner, Some("s"), &[], AUD, Some(APP), Authority::OwnerOrAdmin), Some(Grant::Role));
    }

    #[test]
    fn a_role_for_another_app_or_audience_carries_nothing() {
        let other_app = vec![format!("{AUD}:app:ffeeddccbbaa99887766554433221100:owner")];
        let other_aud = vec![format!("privasys-platform-test:app:{APP}:owner")];
        for roles in [other_app, other_aud] {
            assert_eq!(platform_grant(&roles, Some("s"), &[], AUD, Some(APP), Authority::OwnerOrAdmin), None);
        }
    }

    #[test]
    fn the_owners_team_counts_only_by_exact_subject() {
        let team = vec!["owner-sub".to_string()];
        assert_eq!(platform_grant(&[], Some("owner-sub"), &team, AUD, Some(APP), Authority::Owner), Some(Grant::OwnersTeam));
        assert_eq!(platform_grant(&[], Some("other"), &team, AUD, Some(APP), Authority::Owner), None);
        assert_eq!(platform_grant(&[], None, &team, AUD, Some(APP), Authority::Owner), None);
    }

    #[test]
    fn without_an_app_id_only_the_owners_team_counts() {
        assert_eq!(platform_grant(&role("owner"), Some("x"), &[], AUD, None, Authority::Owner), None);
    }
}
