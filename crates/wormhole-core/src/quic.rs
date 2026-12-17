//! QUIC transport and TLS setup.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};

use crate::error::{Error, Result};

/// ALPN protocol identifier for wormhole connections.
pub const ALPN_PROTOCOL: &[u8] = b"wormhole/0";

/// Maximum concurrent bidirectional streams per connection. One stream
/// carries one forwarded TCP connection, plus the control stream.
const MAX_BIDI_STREAMS: u32 = 1024;

/// QUIC datagram receive buffer. Setting it enables datagram support;
/// forwarded UDP payloads larger than `Connection::max_datagram_size`
/// are dropped by the forwarding code.
const DATAGRAM_RECEIVE_BUFFER_SIZE: usize = 1 << 20;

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

fn transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config.max_concurrent_bidi_streams(MAX_BIDI_STREAMS.into());
    config.datagram_receive_buffer_size(Some(DATAGRAM_RECEIVE_BUFFER_SIZE));
    Arc::new(config)
}

pub fn server_endpoint(addr: SocketAddr, cert: &SelfSignedCert) -> Result<Endpoint> {
    let mut tls_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.clone()], cert.key.clone_key())?;
    tls_config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];

    let crypto = QuicServerConfig::try_from(tls_config)?;
    let mut server_config = ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(transport_config());

    Endpoint::server(server_config, addr).map_err(|source| Error::Bind { addr, source })
}

/// Build a client endpoint.
///
/// With `trust`, the client validates the relay server against that one
/// certificate. Without it, the client accepts any server certificate:
/// encryption without authentication, for local development only.
pub fn client_endpoint(addr: SocketAddr, trust: Option<&SelfSignedCert>) -> Result<Endpoint> {
    let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?;
    let mut tls_config = match trust {
        Some(cert) => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.clone())?;
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        None => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerCertVerifier))
            .with_no_client_auth(),
    };
    tls_config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];

    let crypto = QuicClientConfig::try_from(tls_config)?;
    let mut client_config = ClientConfig::new(Arc::new(crypto));
    client_config.transport_config(transport_config());

    let mut endpoint = Endpoint::client(addr).map_err(|source| Error::Bind { addr, source })?;
    endpoint.set_default_client_config(client_config);

    Ok(endpoint)
}

/// Server certificate verifier that accepts any certificate. Used only
/// when the caller opts in to skipping verification; it provides
/// encryption but no peer authentication.
#[derive(Debug)]
struct SkipServerCertVerifier;

impl rustls::client::danger::ServerCertVerifier for SkipServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, RustlsError> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

/// Host part of a relay address, for use as the TLS server name.
/// Accepts `host`, `host:port`, `[ipv6]`, and `[ipv6]:port` forms.
pub fn relay_server_name(relay_addr: &str) -> String {
    let host = if let Some(rest) = relay_addr.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if let Some((host, port)) = relay_addr.rsplit_once(':') {
        // `host:port` only when the tail is a port and the head has no
        // colon of its own; a bare IPv6 literal keeps every segment.
        if !host.contains(':') && port.parse::<u16>().is_ok() {
            host
        } else {
            relay_addr
        }
    } else {
        relay_addr
    };
    if host.is_empty() {
        "localhost".to_owned()
    } else {
        host.to_owned()
    }
}

/// Resolve a relay address (`host:port` or `[ipv6]:port`) to a socket
/// address, paired with the TLS server name for the same host.
pub async fn resolve_relay_addr(relay_addr: &str) -> Result<(SocketAddr, String)> {
    let addr = tokio::net::lookup_host(relay_addr)
        .await?
        .next()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no address found for relay address `{relay_addr}`"),
            )
        })?;
    Ok((addr, relay_server_name(relay_addr)))
}

impl fmt::Debug for SelfSignedCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelfSignedCert").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_name_from_relay_addr() {
        let cases = [
            ("relay.example.com:4433", "relay.example.com"),
            ("relay.example.com", "relay.example.com"),
            ("127.0.0.1:4433", "127.0.0.1"),
            ("[::1]:4433", "::1"),
            ("[::1]", "::1"),
            ("::1", "::1"),
            ("", "localhost"),
            (":4433", "localhost"),
        ];
        for (relay_addr, want) in cases {
            assert_eq!(relay_server_name(relay_addr), want, "{relay_addr}");
        }
    }
}
