// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The identity provider and attestation servers this build trusts.
//!
//! They are compiled in, so they are part of the enclave's measurement: the
//! host can choose only among them, never replace them. A private deployment
//! that trusts its own identity provider or attestation servers builds its own
//! profile by setting the `PRIVASYS_PROFILE_*` variables at build time, which
//! gives it its own MRENCLAVE for its clients to pin.
//!
//! - `PRIVASYS_PROFILE_OIDC_ISSUER`: the identity provider's issuer URL.
//! - `PRIVASYS_PROFILE_OIDC_JWKS_URI`: its key set URL, on the issuer's origin.
//! - `PRIVASYS_PROFILE_OIDC_AUDIENCES`: comma-separated audiences the host may
//!   choose from (one per environment).
//! - `PRIVASYS_PROFILE_ATTESTATION_SERVERS`: comma-separated attestation
//!   servers that every start must list; the host may add others.

use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use crate::oidc::OidcConfig;

/// The identity provider's issuer.
pub const OIDC_ISSUER: &str = match option_env!("PRIVASYS_PROFILE_OIDC_ISSUER") {
    Some(v) => v,
    None => "https://privasys.id",
};

/// The identity provider's key set, fetched with the compiled web roots.
pub const OIDC_JWKS_URI: &str = match option_env!("PRIVASYS_PROFILE_OIDC_JWKS_URI") {
    Some(v) => v,
    None => "https://privasys.id/jwks",
};

/// The audiences a host may start this build with, comma-separated. The
/// default build is production-only; a dev build sets
/// `PRIVASYS_PROFILE_OIDC_AUDIENCES=privasys-platform-test`, so one build never
/// accepts both and a host cannot start a production enclave with the test
/// audience.
pub const OIDC_AUDIENCES: &str = match option_env!("PRIVASYS_PROFILE_OIDC_AUDIENCES") {
    Some(v) => v,
    None => "privasys-platform",
};

/// The attestation servers every start must list, comma-separated.
pub const ATTESTATION_SERVERS: &str = match option_env!("PRIVASYS_PROFILE_ATTESTATION_SERVERS") {
    Some(v) => v,
    None => "https://as.privasys.org/verify",
};

/// The FIDO2 relying party this build serves. Credentials are stored under it
/// and session tokens carry it, so a host cannot move users to another one.
pub const FIDO2_RP_ID: &str = match option_env!("PRIVASYS_PROFILE_FIDO2_RP_ID") {
    Some(v) => v,
    None => "privasys.org",
};

/// The FIDO2 relying party's display name.
pub const FIDO2_RP_NAME: &str = match option_env!("PRIVASYS_PROFILE_FIDO2_RP_NAME") {
    Some(v) => v,
    None => "Privasys",
};

/// The authenticator models (AAGUIDs, lowercase hex, comma-separated) that
/// registration offers and accepts: the Privasys Wallet by default. This only
/// steers honest authenticators; it is not a security boundary.
pub const FIDO2_AAGUIDS: &str = match option_env!("PRIVASYS_PROFILE_FIDO2_AAGUIDS") {
    Some(v) => v,
    None => "f47ac10b58cc4372a5670e02b2c3d479",
};

/// The compiled AAGUID allowlist.
pub fn fido2_aaguids() -> Vec<&'static str> {
    list(FIDO2_AAGUIDS)
}

/// The role claim this build reads.
pub const ROLE_CLAIM: &str = "roles";
/// The role names an `oidc` block carries when the host names none (the
/// serde defaults of [`OidcConfig`]).
const DEFAULT_MANAGER_ROLE: &str = "privasys-platform:manager";
const DEFAULT_MONITORING_ROLE: &str = "privasys-platform:monitoring";

/// The platform roles for an audience: `<audience>:manager` and
/// `<audience>:monitoring` (`privasys-platform:manager` in production,
/// `privasys-platform-test:manager` on dev).
pub fn platform_roles(audience: &str) -> (String, String) {
    (format!("{audience}:manager"), format!("{audience}:monitoring"))
}

/// The sealed-config entry that pins the audience a vault first started with.
pub const AUDIENCE_PIN_KEY: &str = "core.oidc_audience";

fn list(csv: &str) -> Vec<&str> {
    csv.split(',').map(str::trim).filter(|s| !s.is_empty()).collect()
}

/// The compiled audiences.
pub fn audiences() -> Vec<&'static str> {
    list(OIDC_AUDIENCES)
}

/// The compiled attestation servers.
pub fn base_attestation_servers() -> Vec<&'static str> {
    list(ATTESTATION_SERVERS)
}

/// Checks the host's `oidc` block against this build and fills in the
/// compiled key set. Refused: another issuer, an audience outside the
/// compiled set, a key set other than the compiled one, or role names other
/// than the audience's ([`platform_roles`]). A block that names no roles
/// carries the defaults and gets the audience's roles.
pub fn check_oidc(cfg: &mut OidcConfig) -> Result<(), String> {
    if cfg.issuer != OIDC_ISSUER {
        return Err(format!("oidc issuer {:?} is not this build's ({OIDC_ISSUER})", cfg.issuer));
    }
    if !audiences().iter().any(|a| *a == cfg.audience) {
        return Err(format!("oidc audience {:?} is not one this build accepts ({OIDC_AUDIENCES})", cfg.audience));
    }
    if !cfg.jwks_uri.is_empty() && cfg.jwks_uri != OIDC_JWKS_URI {
        return Err(format!("oidc jwks_uri {:?} is not this build's ({OIDC_JWKS_URI})", cfg.jwks_uri));
    }
    let (manager, monitoring) = platform_roles(&cfg.audience);
    let manager_ok = cfg.manager_role == manager || cfg.manager_role == DEFAULT_MANAGER_ROLE;
    let monitoring_ok = cfg.monitoring_role == monitoring || cfg.monitoring_role == DEFAULT_MONITORING_ROLE;
    if cfg.role_claim != ROLE_CLAIM || !manager_ok || !monitoring_ok {
        return Err("oidc role names are not this build's".to_string());
    }
    cfg.manager_role = manager;
    cfg.monitoring_role = monitoring;
    cfg.jwks_uri = OIDC_JWKS_URI.to_string();
    Ok(())
}

/// The audience pin: `pinned` is the sealed value, if any. Returns the value
/// to seal on a first start, `None` when the pin already holds this audience.
/// Refused when the host starts the enclave with another audience than the
/// one it first started with.
pub fn check_audience_pin(pinned: Option<&[u8]>, audience: &str) -> Result<Option<Vec<u8>>, String> {
    match pinned {
        None => Ok(Some(audience.as_bytes().to_vec())),
        Some(p) if p == audience.as_bytes() => Ok(None),
        Some(p) => Err(format!(
            "oidc audience {:?} differs from the one this enclave first started with ({:?})",
            audience,
            String::from_utf8_lossy(p)
        )),
    }
}

/// Checks the host's attestation server list: no blank entry, and every
/// compiled server present. The host may add servers, never drop these.
pub fn check_attestation_servers(urls: &[String]) -> Result<(), String> {
    if urls.iter().any(|u| u.trim().is_empty()) {
        return Err("attestation_servers: a blank entry".to_string());
    }
    for base in base_attestation_servers() {
        if !urls.iter().any(|u| u == base) {
            return Err(format!("attestation_servers: {base} must be listed (it is this build's base)"));
        }
    }
    Ok(())
}

/// The bytes the identity provider binding (OID `1.3.6.1.4.1.65230.2.5` and
/// the `core.oidc` config leaf) hashes: the issuer, a newline, the audience.
pub fn idp_binding(issuer: &str, audience: &str) -> Vec<u8> {
    format!("{issuer}\n{audience}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_compiled_fido2_profile_is_well_formed() {
        assert!(!FIDO2_RP_ID.is_empty() && !FIDO2_RP_ID.contains(|c: char| c == '/' || c == ':' || c.is_whitespace()));
        let aaguids = fido2_aaguids();
        assert!(!aaguids.is_empty());
        for a in aaguids {
            assert!(a.len() == 32 && a.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{a}");
        }
    }
    use std::vec;

    fn oidc(issuer: &str, audience: &str) -> OidcConfig {
        serde_json::from_value(serde_json::json!({"issuer": issuer, "audience": audience})).unwrap()
    }

    #[test]
    fn the_compiled_provider_is_accepted_and_its_key_set_filled_in() {
        let aud = audiences()[0];
        let mut c = oidc("https://privasys.id", aud);
        check_oidc(&mut c).unwrap();
        assert_eq!(c.jwks_uri, "https://privasys.id/jwks");
        let mut c = oidc("https://privasys.id", aud);
        c.jwks_uri = "https://privasys.id/jwks".into();
        check_oidc(&mut c).unwrap();
    }

    #[test]
    fn another_issuer_audience_key_set_or_role_is_refused() {
        assert!(check_oidc(&mut oidc("https://evil.example", "privasys-platform")).is_err());
        assert!(check_oidc(&mut oidc("https://privasys.id/", "privasys-platform")).is_err());
        assert!(check_oidc(&mut oidc("https://privasys.id", "other")).is_err());
        // The default (production) build accepts one audience only: the test
        // audience needs a dev build.
        if option_env!("PRIVASYS_PROFILE_OIDC_AUDIENCES").is_none() {
            assert_eq!(audiences(), vec!["privasys-platform"]);
            assert!(check_oidc(&mut oidc("https://privasys.id", "privasys-platform-test")).is_err());
        }
        let mut c = oidc("https://privasys.id", "privasys-platform");
        c.jwks_uri = "https://evil.example/jwks".into();
        assert!(check_oidc(&mut c).is_err());
        let mut c = oidc("https://privasys.id", "privasys-platform");
        c.manager_role = "anyone".into();
        assert!(check_oidc(&mut c).is_err());
    }

    #[test]
    fn the_roles_are_the_audiences() {
        let aud = audiences()[0];
        let (manager, monitoring) = platform_roles(aud);
        // Named by the host as the audience's roles (dev hosts do).
        let mut c = oidc("https://privasys.id", aud);
        c.manager_role = manager.clone();
        c.monitoring_role = monitoring.clone();
        check_oidc(&mut c).unwrap();
        // Not named: the defaults become the audience's roles.
        let mut c = oidc("https://privasys.id", aud);
        check_oidc(&mut c).unwrap();
        assert_eq!((c.manager_role, c.monitoring_role), (manager, monitoring));
        // Another environment's roles are refused.
        let other = if aud == "privasys-platform" { "privasys-platform-test" } else { "other" };
        let mut c = oidc("https://privasys.id", aud);
        c.manager_role = format!("{other}:manager");
        assert!(check_oidc(&mut c).is_err());
        assert_eq!(platform_roles("privasys-platform-test").0, "privasys-platform-test:manager");
    }

    #[test]
    fn the_audience_is_pinned_at_the_first_start() {
        assert_eq!(check_audience_pin(None, "privasys-platform").unwrap(), Some(b"privasys-platform".to_vec()));
        assert_eq!(check_audience_pin(Some(b"privasys-platform"), "privasys-platform").unwrap(), None);
        assert!(check_audience_pin(Some(b"privasys-platform"), "privasys-platform-test").is_err());
    }

    #[test]
    fn the_base_server_must_be_listed_and_others_may_be_added() {
        let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        check_attestation_servers(&v(&["https://as.privasys.org/verify"])).unwrap();
        check_attestation_servers(&v(&["https://other.example/verify", "https://as.privasys.org/verify"])).unwrap();
        assert!(check_attestation_servers(&v(&["https://other.example/verify"])).is_err());
        assert!(check_attestation_servers(&v(&[])).is_err());
        assert!(check_attestation_servers(&v(&["https://as.privasys.org/verify", " "])).is_err());
        assert_eq!(vec!["https://as.privasys.org/verify"], base_attestation_servers());
    }

    #[test]
    fn the_binding_is_issuer_newline_audience() {
        assert_eq!(idp_binding("https://privasys.id", "privasys-platform"), b"https://privasys.id\nprivasys-platform".to_vec());
    }
}
