//! `wormhole client`: the ingress tunnel endpoint.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use stable_eyre::eyre::{Result, eyre};
use wormhole_core::backends::{BackendKind, ForwardingBackend, ForwardingBackendTrait};
use wormhole_core::crypto;
use wormhole_core::publish::Publish;
use wormhole_core::quic;

use crate::certstore::{CERT_DIR_ENV, CertStore};

const RELAY_ADDR_ENV: &str = "WORMHOLE_RELAY_ADDR";
const TOKEN_ENV: &str = "WORMHOLE_TOKEN";
const TOKEN_FILE_ENV: &str = "WORMHOLE_TOKEN_FILE";
const TLS_CA_ENV: &str = "WORMHOLE_TLS_CA";
const INSECURE_SKIP_VERIFY_ENV: &str = "WORMHOLE_INSECURE_SKIP_VERIFY";
const SEND_PROXY_V2_ENV: &str = "WORMHOLE_SEND_PROXY_V2";

/// How long to wait for a just-started server to finish writing
/// the cert store before giving up on an explicit store.
const STORE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Poll interval while waiting for the cert store.
const STORE_POLL: std::time::Duration = std::time::Duration::from_millis(100);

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
    /// Directory holding the shared credentials (CA and client token)
    ///
    /// Defaults to the working directory. When a cert store is
    /// present there (`ca.crt` and `client.token`), it supplies
    /// the trust root and, if neither `--token-file` nor `--token`
    /// is given, the token.
    /// An explicit `--cert-dir` additionally waits up to five
    /// seconds for a just-started server to write the store.
    /// `--tls-ca` and `--insecure-skip-verify` take precedence over
    /// the store CA; `--token-file`/`--token` take precedence over
    /// the store token.
    #[arg(
        env = CERT_DIR_ENV,
        long = "cert-dir",
        value_name = "PATH",
        conflicts_with = "tls_ca",
        conflicts_with = "insecure_skip_verify"
    )]
    cert_dir: Option<PathBuf>,
    /// Accept any relay server certificate without verifying it
    ///
    /// This gives encryption without authentication. It exists for
    /// local development with the server's per-process self-signed
    /// certificate. Leave it off whenever a trust root is available.
    #[arg(env = INSECURE_SKIP_VERIFY_ENV, long = "insecure-skip-verify", conflicts_with = "tls_ca", conflicts_with = "cert_dir")]
    insecure_skip_verify: bool,
    /// CA certificate file (PEM) to trust for the relay server
    ///
    /// May be repeated to trust more than one CA. For a relay
    /// serving a self-signed certificate, pass that certificate
    /// file itself: it acts as its own trust root. Certificates
    /// come from `wormhole key generate` / `generate-ca`, or from
    /// external tooling such as OpenSSL. Takes precedence over
    /// the cert store CA.
    #[arg(env = TLS_CA_ENV, long = "tls-ca", value_name = "PATH", conflicts_with = "cert_dir")]
    tls_ca: Vec<PathBuf>,
    /// JWT for the relay server, minted with `wormhole token mint`
    ///
    /// Can also be set with the `WORMHOLE_TOKEN` environment
    /// variable, which keeps it out of the process list. Required
    /// when the server runs with `--token-key`. Takes precedence
    /// over the cert store token, but not over `--token-file`.
    #[arg(long = "token", env = TOKEN_ENV, value_name = "JWT")]
    token: Option<String>,
    /// File holding the JWT for the relay server, minted with
    /// `wormhole token mint`
    ///
    /// The file is read at startup and its contents trimmed. Use
    /// this with a secret mount (for example Docker/Podman
    /// `--secret` or a Compose `secrets:` mount, landing at
    /// `/run/secrets/token`) so the token never appears in the
    /// environment or process list. Can also be set with the
    /// `WORMHOLE_TOKEN_FILE` environment variable, which holds the
    /// path. Required when the server runs with `--token-key`.
    /// Takes precedence over `--token` and the cert store token.
    #[arg(long = "token-file", env = TOKEN_FILE_ENV, value_name = "PATH")]
    token_file: Option<PathBuf>,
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
    /// Send PROXY protocol v2 headers to local services
    ///
    /// Each forwarded TCP connection starts with a PROXY v2 header,
    /// and each forwarded UDP datagram is preceded by one. The header
    /// names the original source and destination endpoints as the
    /// relay server saw them. Enable this only when the local service
    /// is configured to expect and consume the header.
    #[arg(env = SEND_PROXY_V2_ENV, long = "send-proxy-v2")]
    send_proxy_v2: bool,
}

pub async fn run(args: ClientArgs) -> Result<()> {
    let ClientArgs {
        transport_bind,
        relay_addr,
        cert_dir,
        insecure_skip_verify,
        tls_ca,
        token,
        token_file,
        publish,
        send_proxy_v2,
    } = args;

    // Resolve trust and token before binding the endpoint. The
    // cert store in the cert dir (explicit --cert-dir, or the
    // working directory by default) supplies ca.crt as the trust
    // root and client.token when no --token-file/--token is given;
    // explicit --tls-ca wins for trust, and --token-file then
    // --token win for the token. The store is only ever read here:
    // generating credentials is the server's job.
    let store_explicit = cert_dir.is_some();
    let store_dir = cert_dir.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
    let store = CertStore::new(&store_dir);
    // A just-started server writes the store over a few hundred
    // milliseconds (ca.crt first, client.token last). An explicit
    // store waits for both; the implicit CWD store only reads
    // what is already there.
    if token_file.is_none()
        && token.is_none()
        && store.client_token_path().is_none()
        && store_explicit
    {
        tracing::info!(
            dir = %store_dir.display(),
            "waiting for cert store client token from a starting server"
        );
        let deadline = std::time::Instant::now() + STORE_WAIT;
        while store.client_token_path().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(STORE_POLL);
        }
    }
    let file_token = match &token_file {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|error| {
                eyre!(error).wrap_err(format!("failed to read token file `{}`", path.display()))
            })?;
            let token = text.trim().to_owned();
            if token.is_empty() {
                return Err(eyre!("token file `{}` is empty", path.display()));
            }
            tracing::info!(path = %path.display(), "using client token from token file");
            Some(token)
        }
        None => None,
    };
    let token = match (file_token, &token, store.client_token_path()) {
        (Some(token), _, _) => Some(token),
        (None, Some(token), _) => Some(token.clone()),
        (None, None, Some(_)) => {
            let token = store.client_token()?;
            tracing::info!(dir = %store_dir.display(), "using client token from cert store");
            Some(token)
        }
        (None, None, None) => None,
    };

    let endpoint = if insecure_skip_verify {
        tracing::warn!("skipping relay server certificate verification");
        quic::client_endpoint(transport_bind, None)?
    } else if tls_ca.is_empty() && store.ca_cert_path().is_none() && store_explicit {
        // The server may still be writing the store. Wait briefly
        // rather than failing instantly on a startup race.
        tracing::info!(
            dir = %store_dir.display(),
            "waiting for cert store CA from a starting server"
        );
        let deadline = std::time::Instant::now() + STORE_WAIT;
        let ca_path = loop {
            if let Some(path) = store.ca_cert_path() {
                break Some(path);
            }
            if std::time::Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(STORE_POLL);
        };
        match ca_path {
            Some(path) => {
                tracing::info!(
                    ca = %path.display(),
                    dir = %store_dir.display(),
                    "using CA certificate from cert store"
                );
                let cert_pem = std::fs::read_to_string(&path)?;
                let root = crypto::load_cert_pem(&cert_pem)?;
                quic::client_endpoint(transport_bind, Some(&[root]))?
            }
            None => {
                return Err(eyre!(
                    "no CA certificate at {} after waiting: start the relay server \
                     first so it writes the cert store, or copy ca.crt into the \
                     directory",
                    store_dir.display()
                ));
            }
        }
    } else if !tls_ca.is_empty() {
        let mut roots = Vec::with_capacity(tls_ca.len());
        for ca in &tls_ca {
            let cert_pem = std::fs::read_to_string(ca)?;
            roots.push(crypto::load_cert_pem(&cert_pem)?);
        }
        quic::client_endpoint(transport_bind, Some(&roots))?
    } else if let Some(ca_path) = store.ca_cert_path() {
        tracing::info!(
            ca = %ca_path.display(),
            dir = %store_dir.display(),
            "using CA certificate from cert store"
        );
        let cert_pem = std::fs::read_to_string(&ca_path)?;
        let root = crypto::load_cert_pem(&cert_pem)?;
        quic::client_endpoint(transport_bind, Some(&[root]))?
    } else {
        // A locally generated certificate can never match a relay
        // server running as another process, so fail here with the
        // actionable message instead of a TLS handshake error.
        return Err(eyre!(
            "no relay server trust root given: pass --tls-ca <PATH> to validate \
             the server certificate, use a cert store with ca.crt in {} (started \
             by the relay server), or --insecure-skip-verify to connect without \
             verifying it",
            store_dir.display()
        ));
    };
    tracing::info!(local_addr = %endpoint.local_addr()?, "QUIC transport endpoint ready");

    let backend = ForwardingBackend::new(BackendKind::default());
    let run = backend.run_client(endpoint.clone(), relay_addr, token, publish, send_proxy_v2);
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => result?,
        _ = tokio::signal::ctrl_c() => {},
    }
    endpoint.close(0u32.into(), b"shutdown");
    tracing::info!("shutdown complete");
    Ok(())
}
