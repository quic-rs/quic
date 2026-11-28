//! Pure-Rust Ed25519 self-signed X.509 certificate generator for integration testing.
//!
//! Uses `ed25519-dalek` and `rcgen` (with `default-features = false`) — zero C, `ring`,
//! or `aws-lc-rs` dependencies.

use std::sync::Arc;

use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::{Signer as _, SigningKey as DalekSigningKey};
use quon_crypto::CipherSuite;
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::provider::{pure_rust_quic_provider, pure_rust_quic_provider_for_suite};

struct PureEd25519Key {
    key: DalekSigningKey,
    pub_bytes: [u8; 32],
}

impl PureEd25519Key {
    fn generate() -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("os csprng");
        let key = DalekSigningKey::from_bytes(&seed);
        let pub_bytes = key.verifying_key().to_bytes();
        Self { key, pub_bytes }
    }

    fn pkcs8_der(&self) -> Vec<u8> {
        self.key
            .to_pkcs8_der()
            .expect("pkcs8 encode")
            .as_bytes()
            .to_vec()
    }
}

impl PublicKeyData for PureEd25519Key {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

impl SigningKey for PureEd25519Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.key.sign(msg).to_bytes().to_vec())
    }
}

/// Generated pure-Rust Ed25519 certificate chain and PKCS#8 private key for tests.
#[derive(Debug)]
pub struct TestIdentity {
    /// Self-signed leaf certificate in DER format.
    pub cert_der: CertificateDer<'static>,
    /// PKCS#8 DER private key.
    pub key_der: PrivateKeyDer<'static>,
}

/// Generates a fresh pure-Rust Ed25519 self-signed certificate valid for `subject_alt_names`.
#[must_use]
pub fn generate_ed25519_cert(subject_alt_names: &[&str]) -> TestIdentity {
    let key = PureEd25519Key::generate();
    let names: Vec<String> = subject_alt_names.iter().map(|s| (*s).to_owned()).collect();
    let mut params = CertificateParams::new(names).expect("cert params");
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).expect("serial csprng");
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    let cert = params.self_signed(&key).expect("self-signed ed25519 cert");
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.pkcs8_der()));
    TestIdentity { cert_der, key_der }
}

/// Builds a matched pure-Rust `(ClientConfig, ServerConfig)` pair using Ed25519 certificates
/// and the requested ALPN protocol list (e.g., `&[b"h3"]`).
#[must_use]
pub fn build_test_tls_configs(
    alpn: &[&[u8]],
    pinned_suite: Option<CipherSuite>,
) -> (ClientConfig, ServerConfig) {
    let id = generate_ed25519_cert(&["localhost", "quic-rs.test"]);
    let provider = Arc::new(match pinned_suite {
        Some(suite) => pure_rust_quic_provider_for_suite(suite),
        None => pure_rust_quic_provider(),
    });

    let mut roots = RootCertStore::empty();
    roots.add(id.cert_der.clone()).expect("add root cert");

    let mut client_cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();

    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert_der], id.key_der)
        .expect("server cert");
    server_cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();

    (client_cfg, server_cfg)
}
