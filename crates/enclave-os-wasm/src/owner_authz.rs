// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Which verified platform tokens carry an app owner's authority.
//!
//! Owner-only functions and an app's configure entrypoint accept only a
//! token from the platform's identity provider. This module decides, from
//! that token's verified roles and subject, whether it carries the authority
//! the gate asks for.

/// The authority a gate asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    /// `@auth owner` functions: the app's owner role, or a verified subject
    /// on its owners team.
    Owner,
    /// The configure entrypoint: also the app's admin role.
    OwnerOrAdmin,
}

/// How a token was found to carry the authority, for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// The app's owner or admin role in the token.
    Role,
    /// A verified subject on the owners team (tokens issued before the
    /// per-app roles were backfilled).
    OwnersTeam,
}

/// Decide whether a verified platform token carries `want` for an app.
/// `audience` is the platform audience, `app_id_hex` the app's id (if any)
/// and `owners` its owners team.
pub fn platform_grant(
    roles: &[String],
    sub: Option<&str>,
    owners: &[String],
    audience: &str,
    app_id_hex: Option<&str>,
    want: Authority,
) -> Option<Grant> {
    if let Some(id) = app_id_hex {
        let owner_role = format!("{audience}:app:{id}:owner");
        let admin_role = format!("{audience}:app:{id}:admin");
        let has = |r: &String| r == &owner_role || (want == Authority::OwnerOrAdmin && r == &admin_role);
        if roles.iter().any(has) {
            return Some(Grant::Role);
        }
    }
    match sub {
        Some(s) if owners.iter().any(|o| o == s) => Some(Grant::OwnersTeam),
        _ => None,
    }
}
