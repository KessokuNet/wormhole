//! PEM file helpers shared by the certificate commands.

use std::io::Write as _;
use std::path::Path;

use stable_eyre::eyre::{Result, eyre};
use wormhole_core::crypto;

/// Load a certificate and private key from PEM files.
pub(crate) fn load_cert_key(cert_path: &Path, key_path: &Path) -> Result<crypto::CertKeyPair> {
    let cert_pem = std::fs::read_to_string(cert_path)?;
    let key_pem = std::fs::read_to_string(key_path)?;
    Ok(crypto::load_pem(&cert_pem, &key_pem)?)
}

/// Write a PEM file, refusing to overwrite an existing one. Private key
/// files get mode 0600 on Unix.
pub(crate) fn write_pem_file(path: &Path, contents: &str, private: bool) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|source| {
        let message = if source.kind() == std::io::ErrorKind::AlreadyExists {
            format!("refusing to overwrite existing file `{}`", path.display())
        } else {
            format!("failed to create `{}`", path.display())
        };
        eyre!(source).wrap_err(message)
    })?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}
