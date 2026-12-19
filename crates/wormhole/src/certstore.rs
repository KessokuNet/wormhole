//! Directory holding a reusable CA, server certificate, token
//! signing key, and a ready-to-use client token.
//!
//! The relay server provisions the store on first run: a CA, a
//! server certificate signed by it, an ML-DSA-65 token signing key,
//! and a token minted with that key that authorizes every rule
//! (subject `wormhole-local`). The client reuses the same store
//! when present, so a single-machine setup needs no certificate or
//! token flags at all: both processes read `ca.crt` from the store
//! and the client reads `client.token` from it. Across machines,
//! copy the store (minus `ca.key` and `token.key`) to the client.
//!
//! Files are created once with `create_new` and never overwritten,
//! so an existing store in the directory is reused as is. Partial
//! stores (some files present, some not) are completed file by
//! file. The signing key creates the directory; neither side
//! generates credentials it should not hold.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use stable_eyre::eyre::{Result, eyre};
use wormhole_core::crypto;

use crate::pem::{load_cert_key, write_pem_file};

/// `WORMHOLE_CERT_DIR`: directory holding the shared credentials.
/// Defaults to the working directory.
pub const CERT_DIR_ENV: &str = "WORMHOLE_CERT_DIR";

pub const CA_CERT_FILE: &str = "ca.crt";
pub const CA_KEY_FILE: &str = "ca.key";
pub const SERVER_CERT_FILE: &str = "wormhole.crt";
pub const SERVER_KEY_FILE: &str = "wormhole.key";
pub const TOKEN_PRIVATE_FILE: &str = "token.key";
pub const TOKEN_PUBLIC_FILE: &str = "token.pub";
pub const CLIENT_TOKEN_FILE: &str = "client.token";

/// Subject of the token minted into the store.
const LOCAL_TOKEN_SUBJECT: &str = "wormhole-local";

/// Cert store in a directory.
pub struct CertStore<'a> {
    dir: &'a Path,
}

impl<'a> CertStore<'a> {
    pub fn new(dir: &'a Path) -> Self {
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// CA certificate path, if the file load succeeds. Errors are
    /// only reported by `require_*` callers; `shared_ca` keeps the
    /// store optional for the client side.
    pub fn ca_cert_path(&self) -> Option<PathBuf> {
        let path = self.path(CA_CERT_FILE);
        if path.is_file() { Some(path) } else { None }
    }

    /// Token file path, if readable. Kept silent for the same
    /// reason as `ca_cert_path`.
    pub fn client_token_path(&self) -> Option<PathBuf> {
        let path = self.path(CLIENT_TOKEN_FILE);
        if path.is_file() { Some(path) } else { None }
    }

    /// Whether the store already holds a token signing public key.
    /// Used to opt a working-directory store in without an explicit
    /// `--cert-dir`: a pre-provisioned store enables store mode
    /// even when token flags point elsewhere.
    pub fn has_token_public_key(&self) -> bool {
        self.path(TOKEN_PUBLIC_FILE).is_file()
    }

    /// Verify the stored client token against `config`. Fails when
    /// the token was minted for a different key, issuer, or
    /// audience than the server now runs with, so the mismatch is
    /// reported as one startup error instead of rejecting every
    /// client at runtime.
    pub fn verify_client_token(&self, config: &crypto::TokenConfig) -> Result<()> {
        let token = self.client_token().map_err(|error| {
            eyre!(error).wrap_err(format!(
                "failed to read cert store client token `{}`",
                self.path(CLIENT_TOKEN_FILE).display()
            ))
        })?;
        crypto::verify_token(&token, config).map_err(|error| {
            eyre!(
                "cert store client token in `{}` does not verify against the server \
                 token configuration ({error}); delete the file so the server mints \
                 a fresh one, or fix --token-issuer/--token-audience",
                self.dir.display()
            )
        })?;
        Ok(())
    }

    /// Load the shared CA certificate and private key. Errors when
    /// either file is missing or unparseable: the pair is only
    /// useful together.
    pub fn require_ca(&self) -> Result<crypto::CertKeyPair> {
        load_cert_key(&self.path(CA_CERT_FILE), &self.path(CA_KEY_FILE))
    }

    /// Load the shared server certificate and key.
    pub fn require_server_identity(&self) -> Result<crypto::CertKeyPair> {
        load_cert_key(&self.path(SERVER_CERT_FILE), &self.path(SERVER_KEY_FILE))
    }

    /// Ensure the store holds a CA, a server certificate signed by
    /// it (valid for `names`), a token signing key pair, and a
    /// client token minted with that key. Existing files are
    /// reused as is; missing ones are generated and written with
    /// `create_new`, so a pre-existing store is never modified.
    pub fn ensure_server_material(
        &self,
        names: &[String],
        issuer: &str,
        audience: &str,
    ) -> Result<ServerMaterial> {
        let ca = self.ensure_ca()?;
        let identity = self.ensure_server_identity(&ca, names)?;
        let (token_private_pem, token_public_pem) = self.ensure_token_signing_key()?;
        self.ensure_client_token(&token_private_pem, issuer, audience)?;
        Ok(ServerMaterial {
            identity,
            ml_dsa_public_key_pem: token_public_pem,
        })
    }

    fn ensure_ca(&self) -> Result<crypto::CertKeyPair> {
        match load_cert_key(&self.path(CA_CERT_FILE), &self.path(CA_KEY_FILE)) {
            Ok(ca) => {
                tracing::info!(dir = %self.dir.display(), "reusing certificate authority from cert store");
                Ok(ca)
            }
            Err(_) => {
                tracing::info!(dir = %self.dir.display(), "generating certificate authority in cert store");
                self.ensure_dir()?;
                let ca = crypto::generate_ca()?;
                write_new(&self.path(CA_CERT_FILE), ca.cert_pem(), false)?;
                write_new(&self.path(CA_KEY_FILE), ca.key_pem(), true)?;
                // Reload so a racing writer's CA is the one in use.
                self.require_ca()
            }
        }
    }

    fn ensure_server_identity(
        &self,
        ca: &crypto::CertKeyPair,
        names: &[String],
    ) -> Result<crypto::CertKeyPair> {
        match load_cert_key(&self.path(SERVER_CERT_FILE), &self.path(SERVER_KEY_FILE)) {
            Ok(identity) => {
                tracing::info!(dir = %self.dir.display(), "reusing server certificate from cert store");
                Ok(identity)
            }
            Err(_) => {
                tracing::info!(dir = %self.dir.display(), "issuing server certificate into cert store");
                self.ensure_dir()?;
                let identity = crypto::issue_certificate(ca, names)?;
                write_new(&self.path(SERVER_CERT_FILE), identity.cert_pem(), false)?;
                write_new(&self.path(SERVER_KEY_FILE), identity.key_pem(), true)?;
                // Reload so a racing writer's certificate is served.
                self.require_server_identity()
            }
        }
    }

    fn ensure_token_signing_key(&self) -> Result<(String, String)> {
        let (private_ok, public_ok) = (
            self.path(TOKEN_PRIVATE_FILE).is_file(),
            self.path(TOKEN_PUBLIC_FILE).is_file(),
        );
        if private_ok && public_ok {
            let private_pem = std::fs::read_to_string(self.path(TOKEN_PRIVATE_FILE))?;
            let public_pem = std::fs::read_to_string(self.path(TOKEN_PUBLIC_FILE))?;
            tracing::info!(dir = %self.dir.display(), "reusing token signing key from cert store");
            return Ok((private_pem, public_pem));
        }
        tracing::info!(dir = %self.dir.display(), "generating token signing key in cert store");
        self.ensure_dir()?;
        let (private_pem, public_pem) = crypto::generate_signing_key()?;
        if !private_ok {
            write_new(&self.path(TOKEN_PRIVATE_FILE), &private_pem, true)?;
        }
        if !public_ok {
            write_new(&self.path(TOKEN_PUBLIC_FILE), &public_pem, false)?;
        }
        // Return freshly read files so a racing writer's key wins.
        let private_pem = std::fs::read_to_string(self.path(TOKEN_PRIVATE_FILE))?;
        let public_pem = std::fs::read_to_string(self.path(TOKEN_PUBLIC_FILE))?;
        Ok((private_pem, public_pem))
    }

    fn ensure_client_token(
        &self,
        signing_key_pem: &str,
        issuer: &str,
        audience: &str,
    ) -> Result<()> {
        let path = self.path(CLIENT_TOKEN_FILE);
        if path.is_file() {
            tracing::info!(dir = %self.dir.display(), "reusing client token from cert store");
            return Ok(());
        }
        tracing::info!(dir = %self.dir.display(), "minting client token into cert store");
        self.ensure_dir()?;
        let claims = crypto::new_token_claims(
            LOCAL_TOKEN_SUBJECT,
            issuer,
            audience,
            vec![crypto::TokenRule {
                listen_ip: None,
                listen_port: None,
                protocol: None,
                target_host: None,
                target_port: None,
            }],
            None,
        );
        let token = crypto::mint_token(signing_key_pem, &claims, crypto::TokenAlg::MlDsa65)
            .map_err(|error| eyre!("minting cert store client token failed: {error}"))?;
        write_new(&path, &format!("{token}\n"), false)?;
        Ok(())
    }

    /// Read the client token from the store, trimmed.
    pub fn client_token(&self) -> Result<String> {
        let text = std::fs::read_to_string(self.path(CLIENT_TOKEN_FILE))?;
        Ok(text.trim().to_owned())
    }

    fn ensure_dir(&self) -> Result<()> {
        std::fs::create_dir_all(self.dir)?;
        Ok(())
    }
}

/// Material the relay server takes from the cert store.
pub struct ServerMaterial {
    pub identity: crypto::CertKeyPair,
    pub ml_dsa_public_key_pem: String,
}

/// Write a file with `write_pem_file`, tolerating a racing writer
/// that created it first: the existing credentials are valid, so
/// the generated ones are simply discarded by the caller reloading
/// from disk (see `ensure_token_signing_key`).
fn write_new(path: &Path, contents: &str, private: bool) -> Result<()> {
    match write_pem_file(path, contents, private) {
        Ok(()) => Ok(()),
        Err(error) if is_already_exists(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

fn is_already_exists(error: &stable_eyre::eyre::Report) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|source| source.kind() == ErrorKind::AlreadyExists)
}
