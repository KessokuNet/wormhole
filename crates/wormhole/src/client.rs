//! `wormhole client`: the ingress tunnel endpoint.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use futures_util::future::{Either, select};
use stable_eyre::eyre::{Result, eyre};
use wormhole_core::backends::{BackendKind, ForwardingBackend, ForwardingBackendTrait};
use wormhole_core::crypto;
use wormhole_core::publish::Publish;
use wormhole_core::quic;

const RELAY_ADDR_ENV: &str = "WORMHOLE_RELAY_ADDR";
const TOKEN_ENV: &str = "WORMHOLE_TOKEN";
const TLS_CA_ENV: &str = "WORMHOLE_TLS_CA";
const INSECURE_SKIP_VERIFY_ENV: &str = "WORMHOLE_INSECURE_SKIP_VERIFY";

#[derive(Debug, Args)]
pub struct ClientArgs {
    /// Relay server address to connect to (`host:port`)
    ///
    /// Can also be set with the `WORMHOLE_RELAY_ADDR` environment variable.
    #[arg(
        long = "relay-addr",
        env = RELAY_ADDR_ENV,
        required = true,
        value_name = "ADDR"
    )]
    relay_addr: String,
    /// Accept any relay server certificate without verifying it
    ///
    /// This gives encryption without authentication. It exists for
    /// local development with the server's per-process self-signed
    /// certificate. Leave it off whenever a trust root is available.
    #[arg(env = INSECURE_SKIP_VERIFY_ENV, long = "insecure-skip-verify", conflicts_with = "tls_ca")]
    insecure_skip_verify: bool,
    /// CA certificate file (PEM) to trust for the relay server
    ///
    /// May be repeated to trust more than one CA. For a relay
    /// serving a self-signed certificate, pass that certificate
    /// file itself: it acts as its own trust root. Certificates
    /// come from `wormhole key generate` / `generate-ca`, or from
    /// external tooling such as OpenSSL.
    #[arg(env = TLS_CA_ENV, long = "tls-ca", value_name = "PATH")]
    tls_ca: Vec<PathBuf>,
    /// JWT for the relay server, minted with `wormhole token mint`
    ///
    /// Can also be set with the `WORMHOLE_TOKEN` environment
    /// variable, which keeps it out of the process list. Required
    /// when the server runs with `--token-key`.
    #[arg(long = "token", env = TOKEN_ENV, value_name = "JWT")]
    token: Option<String>,
    /// Local QUIC transport bind address (UDP)
    ///
    /// This is only the local socket for the outbound QUIC connection;
    /// it defaults to an ephemeral port on the unspecified address and
    /// is not a forwarded service port. Forwarded ports are configured
    /// with --publish.
    #[arg(
        long = "transport-bind",
        alias = "bind-transport",
        default_value = "0.0.0.0:0",
        value_name = "ADDR"
    )]
    transport_bind: SocketAddr,
    /// Publish a forwarded port (may be repeated)
    ///
    /// Uses Docker-style publish syntax:
    /// `[[listenIP:]listenPort:]targetHost:targetPort[/protocol]`
    ///
    /// An equivalent bracket-grouped form wraps each endpoint:
    /// `[listen]:[target][/protocol]` (separator colon optional).
    ///
    /// The listen address is on the relay server; the target is a local
    /// service on this client. The listen IP defaults to `0.0.0.0`
    /// and the target host defaults to `127.0.0.1`.
    ///
    /// Examples:
    ///   -p 8080:127.0.0.1:80
    ///   -p [8080]:[127.0.0.1:80]
    ///   -p 127.0.0.1:2222:127.0.0.1:22
    ///   -p 8080:3000
    ///   -p 5353:127.0.0.1:53/udp
    #[arg(short = 'p', long = "publish", value_name = "SPEC")]
    publish: Vec<Publish>,
}

pub async fn run(args: ClientArgs) -> Result<()> {
    let ClientArgs {
        transport_bind,
        relay_addr,
        insecure_skip_verify,
        tls_ca,
        token,
        publish,
    } = args;

    let endpoint = if insecure_skip_verify {
        tracing::warn!("skipping relay server certificate verification");
        quic::client_endpoint(transport_bind, None).await?
    } else if !tls_ca.is_empty() {
        let mut roots = Vec::with_capacity(tls_ca.len());
        for ca in &tls_ca {
            let cert_pem = std::fs::read_to_string(ca)?;
            roots.push(crypto::load_cert_pem(&cert_pem)?);
        }
        quic::client_endpoint(transport_bind, Some(&roots)).await?
    } else {
        // A locally generated certificate can never match a relay
        // server running as another process, so fail here with the
        // actionable message instead of a TLS handshake error.
        return Err(eyre!(
            "no relay server trust root given: pass --tls-ca <PATH> to validate \
             the server certificate, or --insecure-skip-verify to connect \
             without verifying it"
        ));
    };
    tracing::info!(local_addr = %endpoint.local_addr()?, "QUIC transport endpoint ready");

    let backend = ForwardingBackend::new(BackendKind::default());
    let run = backend.run_client(endpoint.clone(), relay_addr, token, publish);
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
