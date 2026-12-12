// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Key exchange groups for RA-TLS clients.
//!
//! A mutual RA-TLS client (one that presents its own attested certificate)
//! offers only the hybrid post-quantum group X25519MLKEM768. Its server is an
//! enclave of this platform (Enclave OS Mini on rustls with aws-lc-rs,
//! Enclave OS Virtual on Go), which negotiates the hybrid group, so a server
//! that can only do a classical group fails the handshake.
//!
//! One-way RA-TLS (the client presents no certificate, for example an app
//! calling an RA-TLS server of its choice) and standard TLS keep the
//! provider's default groups: hybrid preferred, classical allowed.
//!
//! No SGX dependency, so `tests/ratls-kx-unit` includes this file on the host.

use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::CryptoProvider;

/// The default provider with X25519MLKEM768 as its only key exchange group.
pub fn hybrid_only_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..default_provider()
    }
}

/// The provider for a client connection: hybrid only when the client
/// presents its own attested certificate (mutual RA-TLS), else the default.
pub fn client_provider(mutual_ratls: bool) -> CryptoProvider {
    if mutual_ratls {
        hybrid_only_provider()
    } else {
        default_provider()
    }
}
