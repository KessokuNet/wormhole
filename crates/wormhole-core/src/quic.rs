//! QUIC transport endpoints.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use rustls::pki_types::CertificateDer;

use crate::crypto::{CertKeyPair, SkipServerCertVerifier, crypto_provider};
use crate::error::{Error, Result};

/// ALPN protocol identifier for wormhole connections. Version 1
/// stream and datagram headers carry peer endpoints, so a version 0
/// peer cannot interwork.
pub const ALPN_PROTOCOL: &[u8] = b"wormhole/1";

/// Maximum concurrent bidirectional streams per connection. One stream
/// carries one forwarded TCP connection, plus the control stream.
const MAX_BIDI_STREAMS: u32 = 1024;

/// QUIC datagram receive buffer. Setting it enables datagram support;
/// forwarded UDP payloads larger than `Connection::max_datagram_size`
/// are dropped by the forwarding code.
const DATAGRAM_RECEIVE_BUFFER_SIZE: usize = 1 << 20;

/// Keepalive ping interval. Well below Quinn's default 30s
/// `max_idle_timeout`, so an idle tunnel connection stays alive
/// indefinitely while a silently dead peer is still detected when
/// the idle timeout expires.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);

fn transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config.max_concurrent_bidi_streams(MAX_BIDI_STREAMS.into());
    // Flow-control windows sized for high-BDP paths. Quinn's defaults
    // (1.25 MiB per stream, tuned for 100 Mbps at 100 ms RTT) cap a
    // single stream at roughly window/RTT, which dominated lossy-path
    // bulk throughput. These values lift that ceiling by more than an
    // order of magnitude; the connection receive window bounds total
    // buffered data across all streams on the connection.
    config.stream_receive_window((16u32 * 1024 * 1024).into());
    config.receive_window((64u32 * 1024 * 1024).into());
    config.send_window(64 * 1024 * 1024);
    config.datagram_receive_buffer_size(Some(DATAGRAM_RECEIVE_BUFFER_SIZE));
    config.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    // BBR seemed to work better than cubic for lossy paths, so we keep it by default
    match std::env::var("WORMHOLE_CC").as_deref() {
        Ok("cubic") => {
            config
                .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
        }
        Ok(other) if !other.is_empty() && other != "bbr" => {
            tracing::warn!(cc = other, "unknown WORMHOLE_CC, keeping BBR");
        }
        _ => {
            config.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
    }
    Arc::new(config)
}

pub fn server_endpoint(addr: SocketAddr, cert: &CertKeyPair) -> Result<Endpoint> {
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
/// With `trust`, the client validates the relay server against those
/// trust roots: CA certificates, or a self-signed server certificate
/// used directly as its own root. Without it, the client accepts any
/// server certificate: encryption without authentication, for local
/// development only.
pub fn client_endpoint(
    addr: SocketAddr,
    trust: Option<&[CertificateDer<'static>]>,
) -> Result<Endpoint> {
    let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?;
    let mut tls_config = match trust {
        Some(certs) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in certs {
                roots.add(cert.clone())?;
            }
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
