//! QUIC transport and TLS setup.

use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::error::{Error, Result};

/// ALPN protocol identifier for wormhole connections.
pub const ALPN_PROTOCOL: &[u8] = b"wormhole/0";

/// A self-signed certificate and its private key.
///
/// Temporary bootstrap identity for local development; real deployments will
/// need persisted certificates or a proper trust model.
pub struct SelfSignedCert {
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

pub fn generate_self_signed() -> Result<SelfSignedCert> {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;

    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into();

    Ok(SelfSignedCert {
        cert: cert.der().clone(),
        key,
    })
}

#[allow(deprecated)] // quinn's default rustls-ring feature uses ring; PQ algorithms aren't needed yet
fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn server_endpoint(addr: SocketAddr, cert: &SelfSignedCert) -> Result<Endpoint> {
    let mut tls_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.clone()], cert.key.clone_key())?;
    tls_config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];

    let crypto = QuicServerConfig::try_from(tls_config)?;
    let server_config = ServerConfig::with_crypto(Arc::new(crypto));

    Endpoint::server(server_config, addr).map_err(|source| Error::Bind { addr, source })
}

pub fn client_endpoint(addr: SocketAddr, cert: &SelfSignedCert) -> Result<Endpoint> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.clone())?;

    let mut tls_config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];

    let crypto = QuicClientConfig::try_from(tls_config)?;
    let client_config = ClientConfig::new(Arc::new(crypto));

    let mut endpoint = Endpoint::client(addr).map_err(|source| Error::Bind { addr, source })?;
    endpoint.set_default_client_config(client_config);

    Ok(endpoint)
}
