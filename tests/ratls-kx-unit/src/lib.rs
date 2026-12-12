// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Host test for `enclave-os-egress/src/kx.rs`: a mutual RA-TLS client offers
//! only the hybrid post-quantum group and refuses a classical-only server;
//! one-way RA-TLS and standard TLS keep the default groups.
//!
//! The egress crate cannot be compiled outside SGX (sgx_types), so this crate
//! includes `kx.rs` via `#[path]` and runs real in-memory rustls handshakes.

#[path = "../../../crates/enclave-os-egress/src/kx.rs"]
pub mod kx;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection};

    use super::kx::{client_provider, hybrid_only_provider};

    struct Server {
        cert: CertificateDer<'static>,
        config: Arc<ServerConfig>,
    }

    fn server(provider: CryptoProvider) -> Server {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["peer.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert = CertificateDer::from(cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        Server { cert, config: Arc::new(config) }
    }

    fn client(provider: CryptoProvider, root: &CertificateDer<'static>) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// Runs the handshake in memory; returns the group the client negotiated.
    fn handshake(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> Result<NamedGroup, rustls::Error> {
        let mut c = ClientConnection::new(client, ServerName::try_from("peer.test").unwrap())?;
        let mut s = ServerConnection::new(server)?;
        for _ in 0..16 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                s.read_tls(&mut &buf[..]).unwrap();
                s.process_new_packets()?;
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                c.read_tls(&mut &buf[..]).unwrap();
                c.process_new_packets()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(c.negotiated_key_exchange_group().unwrap().name());
            }
        }
        panic!("handshake did not finish");
    }

    fn classical_only() -> CryptoProvider {
        CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
            ..default_provider()
        }
    }

    #[test]
    fn the_ratls_provider_offers_the_hybrid_group_only() {
        let groups: Vec<NamedGroup> = hybrid_only_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![NamedGroup::X25519MLKEM768]);
    }

    #[test]
    fn an_enclave_server_negotiates_the_hybrid_group() {
        let s = server(default_provider());
        let group = handshake(client(hybrid_only_provider(), &s.cert), s.config).unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn a_classical_only_server_is_refused() {
        let s = server(classical_only());
        assert!(handshake(client(hybrid_only_provider(), &s.cert), s.config).is_err());
    }

    #[test]
    fn standard_tls_still_reaches_a_classical_server() {
        let s = server(classical_only());
        let group = handshake(client(default_provider(), &s.cert), s.config).unwrap();
        assert_ne!(group, NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn mutual_ratls_refuses_a_classical_server() {
        let s = server(classical_only());
        assert!(handshake(client(client_provider(true), &s.cert), s.config).is_err());
    }

    #[test]
    fn mutual_ratls_negotiates_the_hybrid_group() {
        let s = server(default_provider());
        let group = handshake(client(client_provider(true), &s.cert), s.config).unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn one_way_ratls_still_reaches_a_classical_server() {
        let s = server(classical_only());
        let group = handshake(client(client_provider(false), &s.cert), s.config).unwrap();
        assert_ne!(group, NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn one_way_ratls_prefers_the_hybrid_group() {
        let s = server(default_provider());
        let group = handshake(client(client_provider(false), &s.cert), s.config).unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }
}
