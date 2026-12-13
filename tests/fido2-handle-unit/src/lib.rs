// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Host-side tests of the FIDO2 module's user handles (crates/enclave-os-fido2
//! handle.rs) and session tokens (sessions.rs). The module itself builds only
//! for SGX, so this crate compiles those files on the host, unchanged.

#[allow(dead_code)]
#[path = "../../../crates/enclave-os-fido2/src/types.rs"]
pub mod types;

#[path = "../../../crates/enclave-os-fido2/src/handle.rs"]
pub mod handle;

#[allow(dead_code)]
#[path = "../../../crates/enclave-os-fido2/src/sessions.rs"]
pub mod sessions;

#[cfg(test)]
mod tests {
    use super::handle::*;
    use super::sessions;

    /// A platform subject as privasys.id issues them (synthetic).
    const PLATFORM_SUB: &str = "TestOwnerSub0123456789abcdefABCDEF-_xyzQRS";

    #[test]
    fn issued_handles_are_in_the_namespace_and_distinct() {
        let a = new_runtime_handle().unwrap();
        let b = new_runtime_handle().unwrap();
        assert!(is_runtime_handle(&a) && is_runtime_handle(&b));
        assert_ne!(a, b);
        assert!(a.starts_with(RUNTIME_HANDLE_PREFIX));
        assert_eq!(a.len(), RUNTIME_HANDLE_PREFIX.len() + 22);
    }

    #[test]
    fn a_platform_subject_is_never_a_runtime_handle() {
        assert!(!is_runtime_handle(PLATFORM_SUB));
        assert!(!is_runtime_handle(""));
        assert!(!is_runtime_handle(RUNTIME_HANDLE_PREFIX));
        assert!(!is_runtime_handle("FIDO2:x"));
    }

    #[test]
    fn new_users_are_bounded_per_window() {
        let t0 = 1_000_000;
        for _ in 0..NEW_USERS_PER_WINDOW {
            assert!(allow_new_user(t0));
        }
        assert!(!allow_new_user(t0 + 1));
        assert!(allow_new_user(t0 + NEW_USERS_WINDOW_SECS));
    }

    #[test]
    fn no_session_is_issued_for_an_owner_subject() {
        // The Owner gate and configure compare the caller with the owners
        // team, whose members are platform subjects. A session can only
        // carry an enclave-issued handle, so it can never name one of them.
        sessions::init();
        assert!(sessions::issue_token(100, PLATFORM_SUB, enclave_os_common::platform_profile::FIDO2_RP_ID, "cred", "sid", Some("app".into())).is_err());
        let h = new_runtime_handle().unwrap();
        let t = sessions::issue_token(100, &h, enclave_os_common::platform_profile::FIDO2_RP_ID, "cred", "sid", Some("app".into())).unwrap();
        let e = sessions::validate_token_for_app(&t, 101, "app").unwrap();
        assert!(is_runtime_handle(&e.user_handle));
        assert_ne!(e.user_handle, PLATFORM_SUB);
    }
}
