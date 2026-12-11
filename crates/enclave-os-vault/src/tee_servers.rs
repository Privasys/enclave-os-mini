// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The attestation servers that confirm a TEE principal's quote.

use std::string::String;
use std::vec::Vec;

use crate::types::AttestationProfile;

/// The attestation servers that must confirm a TEE principal's quote: this
/// enclave's own (`own`), always, then each of the profile's not already
/// listed. A profile can add servers but never remove the enclave's; every
/// server must confirm.
///
/// `None` (refuse) when the enclave has no server of its own, when the
/// profile names none, or when a profile entry is blank: the profile must
/// still name at least one server, as before, so no key is loosened.
pub fn tee_servers(profile: &AttestationProfile, own: Vec<String>) -> Option<Vec<String>> {
    let named: Vec<String> = profile.attestation_servers.iter().map(|s| s.url.clone()).collect();
    if named.is_empty() || named.iter().any(|u| u.trim().is_empty()) {
        return None;
    }
    enclave_os_common::attestation_servers::combine_servers(own, named).ok()
}

#[cfg(test)]
mod tests {
    use super::tee_servers;
    use crate::types::{AttestationProfile, AttestationServer};
    use std::string::{String, ToString};
    use std::vec::Vec;

    fn profile(urls: &[&str]) -> AttestationProfile {
        AttestationProfile {
            name: "p".into(),
            measurements: Vec::new(),
            attestation_servers: urls
                .iter()
                .map(|u| AttestationServer { url: (*u).into(), pinned_spki_sha256_hex: None })
                .collect(),
            required_oids: Vec::new(),
            acceptable_tcb_statuses: None,
            allowed_platform_ids: Vec::new(),
        }
    }

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_enclaves_own_servers_always_confirm_with_the_profiles() {
        assert_eq!(
            tee_servers(&profile(&["https://owner"]), v(&["https://own"])),
            Some(v(&["https://own", "https://owner"]))
        );
        // A server on both lists is asked once.
        assert_eq!(
            tee_servers(&profile(&["https://own", "https://owner"]), v(&["https://own"])),
            Some(v(&["https://own", "https://owner"]))
        );
    }

    #[test]
    fn no_own_server_is_refused_even_with_the_profiles() {
        assert_eq!(tee_servers(&profile(&["https://owner"]), Vec::new()), None);
        assert_eq!(tee_servers(&profile(&["https://owner"]), v(&[" "])), None);
    }

    #[test]
    fn a_profile_must_still_name_a_server() {
        // As before the enclave's servers were added: no key is loosened.
        assert_eq!(tee_servers(&profile(&[]), v(&["https://own"])), None);
        assert_eq!(tee_servers(&profile(&[""]), v(&["https://own"])), None);
        assert_eq!(tee_servers(&profile(&["https://owner", " "]), v(&["https://own"])), None);
    }
}
