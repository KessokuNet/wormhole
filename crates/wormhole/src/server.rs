//! `wormhole server`: the relay server.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use clap::Args;
use futures_util::future::{Either, select};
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
const TOKEN_KEY_ED25519_ENV: &str = "WORMHOLE_TOKEN_KEY_ED25519";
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
    /// ML-DSA-65 token signing public key file (PEM) required from clients
    ///
    /// With this flag, a client must present a JWT signed by the
    /// matching private key (see `wormhole token mint`), and the
    /// server binds only the publish rules the token authorizes.
    /// Without any token key flag, any client may publish any port.
    #[arg(env = TOKEN_KEY_ENV, long = "token-key", value_name = "PATH")]
    token_key: Option<PathBuf>,
    /// Legacy Ed25519 token signing public key file (PEM)
    ///
    /// Also accept Ed25519-signed tokens (the `EdDSA` JOSE
    /// algorithm) next to `--token-key`, for rotation: clients can
    /// be moved to ML-DSA-65 tokens one at a time, and this flag is
    /// dropped once no Ed25519 tokens remain in use.
    #[arg(env = TOKEN_KEY_ED25519_ENV, long = "token-key-ed25519", value_name = "PATH")]
    token_key_ed25519: Option<PathBuf>,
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
        token_key_ed25519,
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
    // Build and validate token auth before binding the transport,
    // so a bad key file fails without opening the socket.
    let ml_dsa_public_key_pem = match &token_key {
        Some(path) => Some(read_public_key(path, "--token-key")?),
        None => None,
    };
    let ed25519_public_key_pem = match &token_key_ed25519 {
        Some(path) => Some(read_public_key(path, "--token-key-ed25519")?),
        None => None,
    };
    let auth = if ml_dsa_public_key_pem.is_some() || ed25519_public_key_pem.is_some() {
        let config = crypto::TokenConfig {
            ml_dsa_public_key_pem,
            ed25519_public_key_pem,
            issuer: token_issuer,
            audience: token_audience,
        };
        // A key in the wrong slot (or a malformed file) fails here,
        // at startup, instead of rejecting every token at runtime.
        config.validate()?;
        Some(config)
    } else {
        tracing::warn!("token authentication disabled: any client may publish any port");
        None
    };
    let endpoint = quic::server_endpoint(transport_bind, &identity).await?;
    tracing::info!(local_addr = %endpoint.local_addr()?, "QUIC transport endpoint ready");
    let run = forwarding.run_server(endpoint.clone(), auth, default_listen_ip);
    let shutdown = compio::signal::ctrl_c();
    match select(Box::pin(run), Box::pin(shutdown)).await {
        Either::Left((result, _)) => result?,
        Either::Right((_, _)) => {}
    }
    endpoint.close(0u32.into(), b"shutdown");
    let _ = endpoint.shutdown().await;
    tracing::info!("shutdown complete");
    Ok(())
}

/// Read a token verification (public) key file. Catch the common
/// mix-up at startup: the verification key must be the public half
/// (token.pub), not the signing private key (token.key).
fn read_public_key(path: &std::path::Path, flag: &str) -> Result<String> {
    let public_key_pem = std::fs::read_to_string(path)?;
    if public_key_pem.contains("PRIVATE KEY") {
        return Err(eyre!(
            "{flag} {} is a private key file; pass the public key file instead",
            path.display()
        ));
    }
    Ok(public_key_pem)
}
