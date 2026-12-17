//! `wormhole token`: signing keys (ML-DSA-65 by default, legacy
//! Ed25519 on request) and JWT minting.

use std::path::PathBuf;

use clap::Subcommand;
use stable_eyre::eyre::{Result, eyre};
use wormhole_core::crypto;

use crate::pem::write_pem_file;

const DEFAULT_PRIVATE_OUT: &str = "token.key";
const DEFAULT_PUBLIC_OUT: &str = "token.pub";

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Generate a new signing key pair for minting tokens
    ///
    /// Keep the private key with whoever mints tokens. Give the
    /// public key file to the relay server (as `--token-key` for
    /// ML-DSA-65, or `--token-key-ed25519` for a legacy Ed25519 key).
    /// The default algorithm is ML-DSA-65; pass `--alg EdDSA` only
    /// to mint legacy keys during rotation.
    Keygen {
        /// Signing algorithm for the new key pair
        #[arg(long = "alg", default_value_t = crypto::TokenAlg::MlDsa65, value_name = "ALG")]
        alg: crypto::TokenAlg,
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
    /// with redirection or command substitution. Authorization is
    /// structured: each `--allow` entry names a listen port (or `*`
    /// for any port), an optional target host:port, and a protocol;
    /// omitted parts match anything. The server refuses any
    /// requested rule the token does not allow.
    Mint {
        /// Signing (private) key file (PEM) from `token keygen`
        #[arg(long = "key", required = true, value_name = "PATH")]
        key: PathBuf,
        /// Signing algorithm of the key file; must match `--key`
        /// (ML-DSA-65 keys minted with the default, Ed25519 keys
        /// need `--alg EdDSA`)
        #[arg(long = "alg", default_value_t = crypto::TokenAlg::MlDsa65, value_name = "ALG")]
        alg: crypto::TokenAlg,
        /// Client identity (`sub` claim)
        #[arg(long = "subject", required = true, value_name = "NAME")]
        subject: String,
        /// Allowance rule this token authorizes (may be repeated)
        ///
        /// Forms: `$listen_port`, `$listen_port/$protocol`,
        /// `$listen_port:$target_host:$target_port[/$protocol]`,
        /// with `*` for any port or any target host. An omitted
        /// target means any target on that listen port.
        #[arg(long = "allow", value_name = "RULE")]
        allow: Vec<String>,
        /// Lifetime from now: seconds, or a number with an `s`, `m`,
        /// `h`, or `d` suffix, for example `45m`, `24h`, `30d`.
        /// `never` mints a token with no expiry (`exp` is null); it
        /// stays valid until the signing key is rotated.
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
            alg,
            private_out,
            public_out,
        } => {
            let (private_pem, public_pem) = crypto::generate_signing_key_for(alg)?;
            write_pem_file(&private_out, &private_pem, true)?;
            write_pem_file(&public_out, &public_pem, false)?;
            // Plain prints, not logs: stdout stays usable for capture.
            println!("signing key written to {}", private_out.display());
            println!("public key written to {}", public_out.display());
        }
        TokenCommand::Mint {
            key,
            alg,
            subject,
            allow,
            ttl,
            issuer,
            audience,
        } => {
            let signing_key_pem = std::fs::read_to_string(&key)?;
            let expires_at = parse_ttl(&ttl)?.map(|seconds| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or_default()
                    .saturating_add(seconds)
            });
            if expires_at.is_none() {
                tracing::warn!(
                    "minting token with no expiry; it remains valid until the signing key is rotated"
                );
            }
            let mut rules: Vec<crypto::TokenRule> = Vec::new();
            for spec in &allow {
                rules.push(crypto::parse_allow_rule(spec)?);
            }
            let claims = crypto::new_token_claims(&subject, &issuer, &audience, rules, expires_at);
            let token = crypto::mint_token(&signing_key_pem, &claims, alg).map_err(|error| {
                eyre!(
                    "minting with {alg} failed ({error}); check that --alg matches the key given by --key"
                )
            })?;
            // The token is the only thing on stdout, so callers can
            // capture it with plain redirection.
            println!("{token}");
        }
    }
    Ok(())
}

/// Parse a token lifetime: bare seconds, or a number with an `s`, `m`,
/// `h`, or `d` suffix. `never` (or `0`) means no expiry.
fn parse_ttl(ttl: &str) -> Result<Option<u64>> {
    let ttl = ttl.trim();
    if ttl.eq_ignore_ascii_case("never") || ttl == "0" {
        return Ok(None);
    }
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
        eyre!(
            "invalid ttl `{ttl}` (expected seconds, a number with s, m, h, or d suffix, or never)"
        )
    })?;
    Ok(Some(seconds * multiplier))
}
