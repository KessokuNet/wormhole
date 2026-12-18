//! `wormhole server`: the relay server.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use clap::Args;
use stable_eyre::eyre::{Result, eyre};
use wormhole_core::backends::{BackendKind, ForwardingBackend, ForwardingBackendTrait};
use wormhole_core::crypto;
use wormhole_core::quic;

use crate::certstore::{CERT_DIR_ENV, CertStore};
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
const TLS_HOSTNAME_ENV: &str = "WORMHOLE_TLS_HOSTNAME";
const ACCEPT_PROXY_V2_ENV: &str = "WORMHOLE_ACCEPT_PROXY_V2";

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
    /// Directory holding the shared credentials (CA, server
    /// certificate, token signing key, client token)
    ///
    /// Defaults to the working directory. On first run the server
    /// generates any missing files there: a CA, a server
    /// certificate signed by it for `--tls-hostname`, a token
    /// signing key, and a client token. Existing files are reused
    /// as is. Precedence: explicit `--tls-cert`/`--tls-key` win
    /// over the store; the store is used only when neither is
    /// given. A client sharing this directory needs no TLS or
    /// token flags.
    #[arg(
        env = CERT_DIR_ENV,
        long = "cert-dir",
        value_name = "PATH",
        conflicts_with = "tls_cert",
        conflicts_with = "tls_key"
    )]
    cert_dir: Option<PathBuf>,
    /// Names for the server certificate issued into the cert store
    ///
    /// Hostnames or IP literals that become subject alternative
    /// names; clients must dial one of these names. May be
    /// repeated. Only used when the store generates a new server
    /// certificate; an existing store certificate is reused.
    #[arg(
        env = TLS_HOSTNAME_ENV,
        long = "tls-hostname",
        value_name = "HOST",
        requires = "cert_dir",
        conflicts_with = "tls_cert",
        conflicts_with = "tls_key"
    )]
    tls_hostnames: Vec<String>,
    /// TLS certificate file (PEM) for the QUIC transport
    ///
    /// Give this and `--tls-key` to serve an external certificate
    /// instead of the cert store certificate. The certificate
    /// should name the host clients dial, for example one written
    /// by `wormhole key generate`.
    #[arg(env = TLS_CERT_ENV, long = "tls-cert", value_name = "PATH", requires = "tls_key", conflicts_with = "cert_dir")]
    tls_cert: Option<PathBuf>,
    /// TLS private key file (PEM) for the QUIC transport
    ///
    /// Must be given together with `--tls-cert`.
    #[arg(env = TLS_KEY_ENV, long = "tls-key", value_name = "PATH", requires = "tls_cert", conflicts_with = "cert_dir")]
    tls_key: Option<PathBuf>,
    /// ML-DSA-65 token signing public key file (PEM) required from clients
    ///
    /// With this flag, a client must present a JWT signed by the
    /// matching private key (see `wormhole token mint`), and the
    /// server binds only the publish rules the token authorizes.
    /// Takes precedence over the cert store key. Without any token
    /// key flag and without a cert store, any client may publish
    /// any port.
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
    /// Accept PROXY protocol v2 headers on published ports
    ///
    /// Each TCP connection to a published port must then start with a
    /// PROXY v2 header, and each UDP datagram must carry one. The
    /// header is stripped, and the endpoints it advertises replace
    /// the real connection endpoints when the connection is forwarded.
    /// Enable this only when a trusted proxy that sends PROXY v2
    /// headers (such as a load balancer) is the only path to the
    /// published ports: anyone who can connect to a published port can
    /// otherwise claim any source address.
    #[arg(env = ACCEPT_PROXY_V2_ENV, long = "accept-proxy-v2")]
    accept_proxy_v2: bool,
}

pub async fn run(args: ServerArgs) -> Result<()> {
    let ServerArgs {
        transport_bind,
        backend,
        cert_dir,
        tls_hostnames,
        tls_cert,
        tls_key,
        token_key,
        token_key_ed25519,
        token_issuer,
        token_audience,
        default_listen_ip,
        accept_proxy_v2,
    } = args;

    let forwarding = ForwardingBackend::new(backend);
    tracing::info!(backend = %forwarding.kind(), "forwarding backend selected");
    // Resolve the TLS identity and any store token key before
    // binding anything, so a bad store or key file fails fast.
    // Precedence: explicit --tls-cert/--tls-key, then the cert
    // store (an explicit --cert-dir, a store key already present
    // in the working directory, or the working directory default
    // when no token key flag is given).
    let store_explicit = cert_dir.is_some();
    let store_dir = cert_dir.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
    let store = CertStore::new(&store_dir);
    let use_store = tls_cert.is_none()
        && (store_explicit
            || store.has_token_public_key()
            || (token_key.is_none() && token_key_ed25519.is_none()));
    let (identity, store_token_public_key) = if let (Some(cert), Some(key)) = (&tls_cert, &tls_key)
    {
        (load_cert_key(cert, key)?, None)
    } else if use_store {
        let hostnames = cert_hostnames(&tls_hostnames, transport_bind);
        let material = store.ensure_server_material(&hostnames, &token_issuer, &token_audience)?;
        tracing::info!(
            dir = %store_dir.display(),
            hostnames = ?hostnames,
            "cert store ready: CA and server certificate loaded, token auth enabled with store key"
        );
        (material.identity, Some(material.ml_dsa_public_key_pem))
    } else {
        tracing::warn!(
            "serving an ephemeral self-signed certificate; clients need \
             --insecure-skip-verify to connect"
        );
        (crypto::generate_self_signed()?, None)
    };
    // Build and validate token auth before binding the transport,
    // so a bad key file fails without opening the socket.
    let ml_dsa_public_key_pem = match &token_key {
        Some(path) => Some(read_public_key(path, "--token-key")?),
        None => store_token_public_key.clone(),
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
        if use_store {
            store.verify_client_token(&config)?;
        }
        Some(config)
    } else {
        tracing::warn!("token authentication disabled: any client may publish any port");
        None
    };
    if accept_proxy_v2 {
        tracing::warn!(
            "accepting PROXY v2 headers on published ports: any caller who can \
             connect can claim any source address; enable this only behind a \
             trusted proxy that sends the headers"
        );
    }
    let endpoint = quic::server_endpoint(transport_bind, &identity)?;
    tracing::info!(local_addr = %endpoint.local_addr()?, "QUIC transport endpoint ready");
    let run = forwarding.run_server(endpoint.clone(), auth, default_listen_ip, accept_proxy_v2);
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => result?,
        _ = tokio::signal::ctrl_c() => {},
    }
    endpoint.close(0u32.into(), b"shutdown");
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

/// Cert store names: explicit `--tls-hostname` values, plus loopback
/// names for loopback binds, plus the bind IP when it is a specific
/// address. Order: explicit flags first, then defaults, deduped.
/// Unspecified binds contribute nothing beyond the loopback names:
/// a wildcard bind does not tell clients which name to dial.
fn cert_hostnames(explicit: &[String], bind: SocketAddr) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    macro_rules! push {
        ($name:expr) => {{
            let name = $name;
            if !name.is_empty() && !names.iter().any(|seen| seen == name) {
                names.push(name.to_owned());
            }
        }};
    }
    for name in explicit {
        push!(name);
    }
    match bind.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => {
            push!("127.0.0.1");
            push!("localhost");
        }
        IpAddr::V6(ip) if ip.is_loopback() => {
            push!("::1");
            push!("localhost");
        }
        IpAddr::V4(ip) if !ip.is_unspecified() => push!(&ip.to_string()),
        IpAddr::V6(ip) if !ip.is_unspecified() => push!(&ip.to_string()),
        _ => {}
    }
    if names.is_empty() {
        push!("localhost");
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_hostnames_table() {
        let cases: &[(Vec<String>, SocketAddr, Vec<String>)] = &[
            (
                vec![],
                "127.0.0.1:4433".parse().unwrap(),
                vec!["127.0.0.1".into(), "localhost".into()],
            ),
            (
                vec![],
                "[::1]:4433".parse().unwrap(),
                vec!["::1".into(), "localhost".into()],
            ),
            (
                vec![],
                "0.0.0.0:4433".parse().unwrap(),
                vec!["localhost".into()],
            ),
            (
                vec!["relay.example.com".into()],
                "0.0.0.0:4433".parse().unwrap(),
                vec!["relay.example.com".into()],
            ),
            (
                vec!["127.0.0.1".into()],
                "127.0.0.1:4433".parse().unwrap(),
                vec!["127.0.0.1".into(), "localhost".into()],
            ),
            (
                vec!["relay.example.com".into()],
                "192.0.2.5:4433".parse().unwrap(),
                vec!["relay.example.com".into(), "192.0.2.5".into()],
            ),
            (
                vec![],
                "192.0.2.5:4433".parse().unwrap(),
                vec!["192.0.2.5".into()],
            ),
        ];
        for (explicit, bind, want) in cases {
            assert_eq!(&cert_hostnames(explicit, *bind), want, "bind={bind}");
        }
    }
}
