// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! User handles issued by the enclave.
//!
//! A registration that does not extend a signed-in user creates a new user
//! whose handle the enclave generates here. Callers never choose a handle, so
//! none can name another user, and the prefix keeps every handle apart from
//! the subjects the platform's identity provider issues.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// Prefix of every user handle the enclave issues. The platform's identity
/// provider never issues a subject that starts with it (its account ids are
/// hex or URL-safe base64, and its provider sign-in subjects start with the
/// provider's name, such as "google:"), and it refuses one that would, so a
/// handle in this namespace can never equal a platform subject.
pub const RUNTIME_HANDLE_PREFIX: &str = "fido2:";

/// Whether `handle` was issued by an enclave registration.
pub fn is_runtime_handle(handle: &str) -> bool {
    handle.len() > RUNTIME_HANDLE_PREFIX.len() && handle.starts_with(RUNTIME_HANDLE_PREFIX)
}

/// Most new users a registration may create per window, across the enclave.
/// Each new user adds sealed records, so creation is bounded.
pub const NEW_USERS_PER_WINDOW: u32 = 30;
/// The window for [`NEW_USERS_PER_WINDOW`], in seconds.
pub const NEW_USERS_WINDOW_SECS: u64 = 60;

static NEW_USERS: std::sync::Mutex<(u64, u32)> = std::sync::Mutex::new((0, 0));

/// Count a new user created at `now`; refused once the window is full.
pub fn allow_new_user(now: u64) -> bool {
    let mut w = NEW_USERS.lock().unwrap_or_else(|e| e.into_inner());
    if now >= w.0 + NEW_USERS_WINDOW_SECS {
        *w = (now, 0);
    }
    if w.1 >= NEW_USERS_PER_WINDOW {
        return false;
    }
    w.1 += 1;
    true
}

/// A fresh user handle: the prefix and 16 random bytes, URL-safe base64.
pub fn new_runtime_handle() -> Result<String, String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    SystemRandom::new().fill(&mut bytes).map_err(|_| "RNG failure".to_string())?;
    Ok(format!("{RUNTIME_HANDLE_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
}
