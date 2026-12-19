mod certstore;
mod client;
mod key;
mod pem;
mod server;
mod token;

use clap::{Parser, Subcommand};
use stable_eyre::eyre::Result;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "wormhole",
    version,
    about = "L4 reverse tunnel over QUIC",
    long_about = "Wormhole is an L4 reverse tunnel over QUIC.\n\nThe relay server is the server side of the tunnel; the client is the ingress endpoint that serves the actual local service.\n\nThe relay server reserves a single UDP port for the QUIC transport. Forwarded service ports are separate: the client requests them over the tunnel, and the relay server listens on each one to forward traffic through to the client's local service."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the relay server
    ///
    /// Reserves one UDP port for the QUIC transport, and
    /// listens on forwarded service ports (TCP and UDP) requested by the client.
    Server(server::ServerArgs),
    /// Run the ingress tunnel endpoint
    ///
    /// The client is the ingress side of the tunnel and serves the actual
    /// local service. It connects out to the relay server to establish the
    /// reverse tunnel, then forwards traffic arriving over the tunnel to
    /// the local service.
    Client(client::ClientArgs),
    /// Manage TLS certificates and keys
    ///
    /// Certificates are written as PEM files for use with
    /// `server --tls-cert/--tls-key` and `client --tls-ca`.
    Key {
        #[command(subcommand)]
        command: key::KeyCommand,
    },
    /// Mint client tokens (JWT)
    ///
    /// Tokens are signed with an ML-DSA-65 key from `token keygen`
    /// (legacy Ed25519 keys take `--alg EdDSA`). The relay server
    /// verifies them with the public key and binds only the publish
    /// rules a token authorizes.
    Token {
        #[command(subcommand)]
        command: token::TokenCommand,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    stable_eyre::install()?;
    init_tracing();

    let cli = Cli::parse();

    match cli.command {
        Command::Server(args) => server::run(args).await?,
        Command::Client(args) => client::run(args).await?,
        Command::Key { command } => key::run(command)?,
        Command::Token { command } => token::run(command)?,
    }

    Ok(())
}

/// Default log filter used when `RUST_LOG` is unset or invalid.
/// Set `RUST_LOG=trace` for per-datagram tracing.
const DEFAULT_LOG_FILTER: &str = "info";

fn init_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    // Logs go to stderr so stdout stays usable for machine output,
    // notably the token printed by `token mint`.
    #[cfg(feature = "tracy")]
    if std::env::var_os("WORMHOLE_TRACY").is_some_and(|value| value == "1") {
        use tracing_subscriber::layer::{Layer, SubscriberExt};
        use tracing_subscriber::util::SubscriberInitExt;
        let _ = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_filter(filter),
            )
            .with(tracing_tracy::TracyLayer::default())
            .try_init();
        return;
    }
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}
