mod client;
mod key;
mod pem;
mod server;
mod token;

use clap::{Parser, Subcommand};
use stable_eyre::eyre::{self, Result};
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

fn main() -> Result<()> {
    stable_eyre::install()?;
    init_tracing();

    let cli = Cli::parse();
    let result = build_runtime()?.block_on(async move {
        match cli.command {
            Command::Server(args) => server::run(args).await?,
            Command::Client(args) => client::run(args).await?,
            Command::Key { command } => key::run(command)?,
            Command::Token { command } => token::run(command)?,
        }
        Ok::<(), stable_eyre::eyre::Report>(())
    });
    result
}

fn build_runtime() -> Result<compio_runtime::Runtime> {
    let mut builder = compio_runtime::Runtime::builder();
    if let Ok(value) = std::env::var("WORMHOLE_EVENT_INTERVAL") {
        let interval: usize = value
            .trim()
            .parse()
            .map_err(|_| eyre::eyre!("invalid WORMHOLE_EVENT_INTERVAL: {value}"))?;
        builder.event_interval(interval);
    }
    let mut proactor = compio_driver::ProactorBuilder::new();
    if let Ok(driver) = std::env::var("WORMHOLE_DRIVER") {
        match driver.trim() {
            "poll" | "polling" => {
                proactor.driver_type(compio_driver::DriverType::Poll);
            }
            "uring" | "io-uring" | "io_uring" => {
                proactor.driver_type(compio_driver::DriverType::IoUring);
            }
            _ => return Err(eyre::eyre!("invalid WORMHOLE_DRIVER: {driver}")),
        }
    }
    if std::env::var("WORMHOLE_COOP_TASKRUN").is_ok_and(|v| v.trim() == "1") {
        proactor.coop_taskrun(true);
    }
    if std::env::var("WORMHOLE_SINGLE_ISSUER").is_ok_and(|v| v.trim() == "1") {
        proactor.single_issuer(true);
    }
    builder.with_proactor(proactor);
    Ok(builder.build()?)
}

/// Default log filter used when `RUST_LOG` is unset or invalid.
/// Set `RUST_LOG=trace` for per-datagram tracing.
const DEFAULT_LOG_FILTER: &str = "info";

fn init_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    // Logs go to stderr so stdout stays usable for machine output,
    // notably the token printed by `token mint`.
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}
