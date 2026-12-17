//! `wormhole token`: Ed25519 signing keys and JWT minting.

use std::path::PathBuf;

use clap::Subcommand;
use stable_eyre::eyre::{Result, eyre};
use wormhole_core::crypto;
use wormhole_core::publish::Publish;

use crate::pem::write_pem_file;

const DEFAULT_PRIVATE_OUT: &str = "token.key";
const DEFAULT_PUBLIC_OUT: &str = "token.pub";

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Generate a new Ed25519 signing key pair for minting tokens
    ///
    /// Keep the private key with whoever mints tokens. Give the
    /// public key file to the relay server as `--token-key`.
    Keygen {
        /// Signing (private) key output file (PEM, mode 0600)
        #[arg(long = "private-out", default_value = DEFAULT_PRIVATE_OUT, value_name = "PATH")]
        private_out: PathBuf,
        /// Verification (public) key output file (PEM)
        #[arg(long = "public-out", default_value = DEFAULT_PUBLIC_OUT, value_name = "PATH")]
        public_out: PathBuf,
    },
    /// Mint a token for a client
    ///
    /// The token is printed to stdout, one line, so it can be captured
    /// with redirection or command substitution. Each `-p` rule uses
    /// the same publish syntax as the client and is stored in the
    /// token in canonical form; the server refuses any requested rule
    /// the token does not list.
    Mint {
        /// Signing (private) key file (PEM) from `token keygen`
        #[arg(long = "key", required = true, value_name = "PATH")]
        key: PathBuf,
        /// Client identity (`sub` claim)
        #[arg(long = "subject", required = true, value_name = "NAME")]
        subject: String,
        /// Publish rule this token authorizes (may be repeated)
        #[arg(short = 'p', long = "publish", value_name = "SPEC")]
        publish: Vec<Publish>,
        /// Lifetime from now: seconds, or a number with an `s`, `m`,
        /// `h`, or `d` suffix, for example `45m`, `24h`, `30d`
        #[arg(long = "ttl", default_value = "24h", value_name = "DURATION")]
        ttl: String,
        /// Issuer claim; must match the server's `--token-issuer`
        #[arg(long = "issuer", default_value = crypto::DEFAULT_TOKEN_ISSUER)]
        issuer: String,
        /// Audience claim; must match the server's `--token-audience`
        #[arg(long = "audience", default_value = crypto::DEFAULT_TOKEN_AUDIENCE)]
        audience: String,
    },
}

pub fn run(command: TokenCommand) -> Result<()> {
    match command {
        TokenCommand::Keygen {
            private_out,
            public_out,
        } => {
            let (private_pem, public_pem) = crypto::generate_signing_key()?;
            write_pem_file(&private_out, &private_pem, true)?;
            write_pem_file(&public_out, &public_pem, false)?;
            // Plain prints, not logs: stdout stays usable for capture.
            println!("signing key written to {}", private_out.display());
            println!("public key written to {}", public_out.display());
        }
        TokenCommand::Mint {
            key,
            subject,
            publish,
            ttl,
            issuer,
            audience,
        } => {
            let signing_key_pem = std::fs::read_to_string(&key)?;
            let expires_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or_default()
                + parse_ttl(&ttl)?;
            let claims = crypto::new_token_claims(
                &subject,
                &issuer,
                &audience,
                publish.iter().map(ToString::to_string).collect(),
                expires_at,
            );
            let token = crypto::mint_token(&signing_key_pem, &claims)?;
            // The token is the only thing on stdout, so callers can
            // capture it with plain redirection.
            println!("{token}");
        }
    }
    Ok(())
}

/// Parse a token lifetime: bare seconds, or a number with an `s`, `m`,
/// `h`, or `d` suffix.
fn parse_ttl(ttl: &str) -> Result<u64> {
    let (digits, multiplier) = match ttl.trim().strip_suffix(['s', 'm', 'h', 'd']) {
        Some(rest) => {
            let multiplier = match ttl.trim().chars().last().unwrap() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                _ => 86400,
            };
            (rest, multiplier)
        }
        None => (ttl.trim(), 1),
    };
    let seconds: u64 = digits.parse().map_err(|_| {
        eyre!("invalid ttl `{ttl}` (expected seconds or a number with s, m, h, or d suffix)")
    })?;
    Ok(seconds * multiplier)
}
