use std::net::SocketAddr;

use clap::{Parser, Subcommand};
use stable_eyre::eyre::Result;
use tracing_subscriber::EnvFilter;
use wormhole_core::backends::{BackendKind, ForwardingBackend, QuicUserspaceBackend};
use wormhole_core::publish::Publish;
use wormhole_core::quic;

#[derive(Debug, Parser)]
#[command(
    name = "wormhole",
    version,
    about = "L4 reverse tunnel over QUIC",
    long_about = "Wormhole is an L4 reverse tunnel over QUIC.\n\nThe relay server is the server side of the tunnel; the client is the ingress endpoint that serves the actual local service.\n\nThe relay server reserves a single UDP port for the QUIC transport. Forwarded TCP service ports are separate: the client requests them over the tunnel, and the relay server listens on each one to forward traffic through to the client's local service."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the relay server
    ///
    /// The relay server reserves one UDP port for the QUIC transport, and
    /// listens on forwarded TCP service ports requested by the client.
    Server {
        /// QUIC transport listen address (UDP)
        ///
        /// This is the tunnel's only reserved port. It is not a forwarded
        /// service port.
        #[arg(
            long = "transport-bind",
            alias = "bind-transport",
            default_value = "127.0.0.1:4433",
            value_name = "ADDR"
        )]
        transport_bind: SocketAddr,
        /// Forwarding backend: `quic-userspace` or `xdp-ebpf`
        #[arg(
            long = "backend",
            default_value = "quic-userspace",
            value_name = "BACKEND"
        )]
        backend: BackendKind,
    },
    /// Run the ingress tunnel endpoint
    ///
    /// The client is the ingress side of the tunnel and serves the actual
    /// local service. It connects out to the relay server to establish the
    /// reverse tunnel, then forwards traffic arriving over the tunnel to
    /// the local service.
    Client {
        /// Relay server address to connect to (`host:port`)
        ///
        /// Can also be set with the `WORMHOLE_RELAY_ADDR` environment variable.
        #[arg(
            long = "relay-addr",
            env = "WORMHOLE_RELAY_ADDR",
            required = true,
            value_name = "ADDR"
        )]
        relay_addr: String,
        /// Accept any relay server certificate without verifying it
        ///
        /// This gives encryption without authentication. It exists for
        /// local development with the server's per-process self-signed
        /// certificate. Leave it off whenever a trust root is available.
        #[arg(long = "insecure-skip-verify")]
        insecure_skip_verify: bool,
        /// Local QUIC transport bind address (UDP)
        ///
        /// This is only the local socket for the outbound QUIC connection;
        /// it defaults to an ephemeral port and is not a forwarded service
        /// port. Forwarded ports are configured with --publish.
        #[arg(
            long = "transport-bind",
            alias = "bind-transport",
            default_value = "127.0.0.1:0",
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
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    stable_eyre::install()?;
    init_tracing();

    let cli = Cli::parse();

    match cli.command {
        Command::Server {
            transport_bind,
            backend,
        } => {
            let forwarding = ForwardingBackend::new(backend)?;
            tracing::info!(backend = %forwarding.kind(), "forwarding backend selected");
            let identity = quic::generate_self_signed()?;
            let endpoint = quic::server_endpoint(transport_bind, &identity)?;
            tracing::info!(local_addr = %endpoint.local_addr()?, "QUIC transport endpoint ready");

            let run = QuicUserspaceBackend::run_server(endpoint.clone());
            tokio::pin!(run);
            tokio::select! {
                result = &mut run => result?,
                _ = tokio::signal::ctrl_c() => {},
            }
            endpoint.close(0u32.into(), b"shutdown");
        }
        Command::Client {
            transport_bind,
            relay_addr,
            insecure_skip_verify,
            publish,
        } => {
            // Without --insecure-skip-verify the client trusts only a
            // certificate it generated itself, so it cannot validate a
            // relay server running as a separate process yet. That path
            // exists for a future pinned or persisted trust root.
            let endpoint = if insecure_skip_verify {
                tracing::warn!("skipping relay server certificate verification");
                quic::client_endpoint(transport_bind, None)?
            } else {
                let identity = quic::generate_self_signed()?;
                quic::client_endpoint(transport_bind, Some(&identity))?
            };
            tracing::info!(local_addr = %endpoint.local_addr()?, "QUIC transport endpoint ready");

            let run = QuicUserspaceBackend::run_client(endpoint.clone(), relay_addr, publish);
            tokio::pin!(run);
            tokio::select! {
                result = &mut run => result?,
                _ = tokio::signal::ctrl_c() => {},
            }
            endpoint.close(0u32.into(), b"shutdown");
        }
    }

    tracing::info!("shutdown complete");
    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}
