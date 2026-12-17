//! `wormhole key`: certificate and key management.

use std::path::PathBuf;

use clap::Subcommand;
use stable_eyre::eyre::Result;
use wormhole_core::crypto;

use crate::pem::{load_cert_key, write_pem_file};

const DEFAULT_CERT_OUT: &str = "wormhole.crt";
const DEFAULT_KEY_OUT: &str = "wormhole.key";
const DEFAULT_CA_CERT_OUT: &str = "ca.crt";
const DEFAULT_CA_KEY_OUT: &str = "ca.key";

#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Generate a server (end-entity) certificate and private key
    ///
    /// This does not create a CA; use `generate-ca` for that. By
    /// default the certificate is self-signed. With `--ca-cert` and
    /// `--ca-key` it is signed by that external CA instead, so clients
    /// trusting the CA accept it. `$hostname` may be repeated; it
    /// becomes a subject alternative name, and clients must dial one
    /// of these names to validate the certificate.
    Generate {
        /// Certificate output file (PEM)
        #[arg(long = "cert-out", default_value = DEFAULT_CERT_OUT, value_name = "PATH")]
        cert_out: PathBuf,
        /// Private key output file (PEM, mode 0600)
        #[arg(long = "key-out", default_value = DEFAULT_KEY_OUT, value_name = "PATH")]
        key_out: PathBuf,
        /// Hostname or IP literal to put in the certificate (may be repeated)
        #[arg(long = "hostname", default_value = crypto::DEFAULT_HOSTNAME, value_name = "HOST")]
        hostnames: Vec<String>,
        /// CA certificate file (PEM) to sign the new certificate with
        ///
        /// Must be given together with `--ca-key`.
        #[arg(long = "ca-cert", value_name = "PATH", requires = "ca_key")]
        ca_cert: Option<PathBuf>,
        /// CA private key file (PEM) to sign the new certificate with
        ///
        /// Must be given together with `--ca-cert`.
        #[arg(long = "ca-key", value_name = "PATH", requires = "ca_cert")]
        ca_key: Option<PathBuf>,
    },
    /// Generate a certificate authority (CA) certificate and key
    ///
    /// The CA can sign server certificates with
    /// `key generate --ca-cert/--ca-key`, and acts as the trust root
    /// clients pass as `--tls-ca`. It is not itself a server
    /// certificate: issue a leaf with `generate` for the relay.
    GenerateCa {
        /// CA certificate output file (PEM)
        #[arg(long = "cert-out", default_value = DEFAULT_CA_CERT_OUT, value_name = "PATH")]
        cert_out: PathBuf,
        /// CA private key output file (PEM, mode 0600)
        #[arg(long = "key-out", default_value = DEFAULT_CA_KEY_OUT, value_name = "PATH")]
        key_out: PathBuf,
    },
}

pub fn run(command: KeyCommand) -> Result<()> {
    match command {
        KeyCommand::Generate {
            cert_out,
            key_out,
            hostnames,
            ca_cert,
            ca_key,
        } => {
            let pair = match (&ca_cert, &ca_key) {
                (Some(ca_cert), Some(ca_key)) => {
                    let ca = load_cert_key(ca_cert, ca_key)?;
                    crypto::issue_certificate(&ca, &hostnames)?
                }
                _ => crypto::generate_self_signed_for(&hostnames)?,
            };
            write_pem_file(&cert_out, pair.cert_pem(), false)?;
            write_pem_file(&key_out, pair.key_pem(), true)?;
            tracing::info!(cert = %cert_out.display(), key = %key_out.display(), "certificate written");
        }
        KeyCommand::GenerateCa { cert_out, key_out } => {
            let pair = crypto::generate_ca()?;
            write_pem_file(&cert_out, pair.cert_pem(), false)?;
            write_pem_file(&key_out, pair.key_pem(), true)?;
            tracing::info!(cert = %cert_out.display(), key = %key_out.display(), "CA certificate written");
        }
    }
    Ok(())
}
