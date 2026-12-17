//! `wormhole server`: the relay server.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use clap::Args;
use stable_eyre::eyre::{Result, eyre};
use wormhole_core::backends::{BackendKind, ForwardingBackend, ForwardingBackendTrait};
use wormhole_core::crypto;
use wormhole_core::quic;

use crate::pem::load_cert_key;

const TRANSPORT_BIND_ENV: &str = "WORMHOLE_TRANSPORT_BIND";
const BACKEND_ENV: &str = "WORMHOLE_BACKEND";
const TLS_CERT_ENV: &str = "WORMHOLE_TLS_CERT";
const TLS_KEY_ENV: &str = "WORMHOLE_TLS_KEY";
const TOKEN_KEY_ENV: &str = "WORMHOLE_TOKEN_KEY";
const TOKEN_ISSUER_ENV: &str = "WORMHOLE_TOKEN_ISSUER";
const TOKEN_AUDIENCE_ENV: &str = "WORMHOLE_TOKEN_AUDIENCE";
const DEFAULT_LISTEN_IP_ENV: &str = "WORMHOLE_DEFAULT_LISTEN_IP";

#[derive(Debug, Args)]
pub struct ServerArgs {
    /// QUIC transport listen address (UDP)
    ///
    /// This is the tunnel's only reserved port. It is not a forwarded
    /// service port.
    #[arg(
        env = TRANSPORT_BIND_ENV,
        long = "transport-bind",
        alias = "bind-transport",
        default_value = "127.0.0.1:4433",
        value_name = "ADDR"
    )]
    transport_bind: SocketAddr,
    /// Forwarding backend: `quic-userspace` or `xdp-ebpf`
    #[arg(
        env = BACKEND_ENV,
        long = "backend",
        default_value = "quic-userspace",
        value_name = "BACKEND"
    )]
    backend: BackendKind,
    /// TLS certificate file (PEM) for the QUIC transport
    ///
    /// Give this and `--tls-key` to serve a persisted certificate
    /// instead of a fresh self-signed one per process. The
    /// certificate should name the host clients dial, for example
    /// one written by `wormhole key generate`.
    #[arg(env = TLS_CERT_ENV, long = "tls-cert", value_name = "PATH", requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// TLS private key file (PEM) for the QUIC transport
    ///
    /// Must be given together with `--tls-cert`.
    #[arg(env = TLS_KEY_ENV, long = "tls-key", value_name = "PATH", requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Token signing public key file (PEM) required from clients
    ///
    /// With this flag, a client must present a JWT signed by the
    /// matching private key (see `wormhole token mint`), and the
    /// server binds only the publish rules the token authorizes.
    /// Without it, any client may publish any port.
    #[arg(env = TOKEN_KEY_ENV, long = "token-key", value_name = "PATH")]
    token_key: Option<PathBuf>,
    /// Required token issuer (`iss` claim)
    #[arg(env = TOKEN_ISSUER_ENV, long = "token-issuer", default_value = crypto::DEFAULT_TOKEN_ISSUER)]
    token_issuer: String,
    /// Required token audience (`aud` claim)
    #[arg(env = TOKEN_AUDIENCE_ENV, long = "token-audience", default_value = crypto::DEFAULT_TOKEN_AUDIENCE)]
    token_audience: String,
    /// Listen IP for forwarded ports whose publish rule names none
    ///
    /// A publish rule without a listen IP binds `0.0.0.0` by default.
    /// Set this, for example to `127.0.0.1`, to bind that address
    /// instead. Rules that name a listen IP explicitly are unaffected.
    #[arg(env = DEFAULT_LISTEN_IP_ENV, long = "default-listen-ip", value_name = "IP")]
    default_listen_ip: Option<IpAddr>,
}

pub async fn run(args: ServerArgs) -> Result<()> {
    let ServerArgs {
        transport_bind,
        backend,
        tls_cert,
        tls_key,
        token_key,
        token_issuer,
        token_audience,
        default_listen_ip,
    } = args;

    let forwarding = ForwardingBackend::new(backend);
    tracing::info!(backend = %forwarding.kind(), "forwarding backend selected");
    let identity = match (&tls_cert, &tls_key) {
        (Some(cert), Some(key)) => load_cert_key(cert, key)?,
        _ => {
            tracing::warn!(
                "no --tls-cert given: serving an ephemeral self-signed certificate; \
                 clients need --insecure-skip-verify to connect"
            );
            crypto::generate_self_signed()?
        }
    };
    let endpoint = quic::server_endpoint(transport_bind, &identity)?;
    tracing::info!(local_addr = %endpoint.local_addr()?, "QUIC transport endpoint ready");

    let auth = match &token_key {
        Some(path) => {
            let public_key_pem = std::fs::read_to_string(path)?;
            // Catch the common mix-up at startup: the verification
            // key must be the public half (token.pub), not the
            // signing private key (token.key).
            if public_key_pem.contains("PRIVATE KEY") {
                return Err(eyre!(
                    "--token-key {} is a private key file; pass the public key file instead",
                    path.display()
                ));
            }
            Some(crypto::TokenConfig {
                public_key_pem,
                issuer: token_issuer,
                audience: token_audience,
            })
        }
        None => {
            tracing::warn!("token authentication disabled: any client may publish any port");
            None
        }
    };
    let run = forwarding.run_server(endpoint.clone(), auth, default_listen_ip);
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => result?,
        _ = tokio::signal::ctrl_c() => {},
    }
    endpoint.close(0u32.into(), b"shutdown");
    tracing::info!("shutdown complete");
    Ok(())
}
