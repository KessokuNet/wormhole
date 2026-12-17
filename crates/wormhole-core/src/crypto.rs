//! TLS certificates and keys: generation, CA issuance, and PEM loading.
//!
//! The `key` subcommand writes these certificates to files. The relay
//! server serves one with `server_endpoint`; clients trust a CA (or a
//! self-signed server certificate itself) through `client_endpoint`.

use std::fmt;
use std::io::Read as _;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName,
};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tracing::info;

use crate::error::{Error, Result};

/// A certificate and its private key, in DER and PEM forms.
///
/// The PEM forms are what the `key` subcommand writes to files and what
/// `load_pem` reads back. The DER forms feed the QUIC TLS configuration.
pub struct CertKeyPair {
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
    cert_pem: String,
    key_pem: String,
}

impl CertKeyPair {
    /// The certificate in PEM form.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// The private key in PEM form.
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    fn from_rcgen(cert: rcgen::Certificate, signing_key: rcgen::KeyPair) -> Self {
        Self {
            cert: cert.der().clone(),
            key: PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            cert_pem: cert.pem(),
            key_pem: signing_key.serialize_pem(),
        }
    }
}

impl fmt::Debug for CertKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertKeyPair").finish_non_exhaustive()
    }
}

/// Generate a self-signed certificate for `localhost`, for local
/// development without files on disk.
pub fn generate_self_signed() -> Result<CertKeyPair> {
    info!("generating self-signed certificate for `{DEFAULT_HOSTNAME}`");
    generate_self_signed_for(&[DEFAULT_HOSTNAME.to_owned()])
}

/// Generate a self-signed certificate with the given hostnames (or IP
/// literals) as subject alternative names.
#[tracing::instrument(level = "info", skip(hostnames), fields(hostnames = ?hostnames))]
pub fn generate_self_signed_for(hostnames: &[String]) -> Result<CertKeyPair> {
    info!(?hostnames, "generating self-signed certificate");
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(hostnames.to_vec())?;
    Ok(CertKeyPair::from_rcgen(cert, signing_key))
}

/// Generate a self-signed certificate authority for signing other
/// certificates with `issue_certificate`, or for clients to trust.
#[tracing::instrument(level = "info")]
pub fn generate_ca() -> Result<CertKeyPair> {
    info!("generating certificate authority");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let mut distinguished_name = rcgen::DistinguishedName::new();
    distinguished_name.push(rcgen::DnType::CommonName, "wormhole CA");
    params.distinguished_name = distinguished_name;

    let signing_key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&signing_key)?;
    Ok(CertKeyPair::from_rcgen(cert, signing_key))
}

/// Generate a certificate for `hostnames`, signed by the given CA
/// certificate and key. The CA may come from `generate_ca` or from
/// `load_pem` on files produced by an external CA.
#[tracing::instrument(level = "info", skip(ca, hostnames), fields(hostnames = ?hostnames))]
pub fn issue_certificate(ca: &CertKeyPair, hostnames: &[String]) -> Result<CertKeyPair> {
    info!(?hostnames, "issuing certificate signed by CA");
    let ca_key = rcgen::KeyPair::from_pem(&ca.key_pem)?;
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.cert_pem, ca_key)?;

    let mut params = rcgen::CertificateParams::new(hostnames.to_vec())?;
    params.use_authority_key_identifier_extension = true;
    let signing_key = rcgen::KeyPair::generate()?;
    let cert = params.signed_by(&signing_key, &issuer)?;
    Ok(CertKeyPair::from_rcgen(cert, signing_key))
}

/// Load the first certificate from PEM text, as written by the `key`
/// subcommand or by external tooling such as OpenSSL.
#[tracing::instrument(level = "info", skip(cert_pem), fields(len = cert_pem.len()))]
pub fn load_cert_pem(cert_pem: &str) -> Result<CertificateDer<'static>> {
    info!(len = cert_pem.len(), "loading certificate from PEM");
    for item in rustls_pemfile::read_all(&mut cert_pem.as_bytes())? {
        if let rustls_pemfile::Item::X509Certificate(der) = item {
            return Ok(CertificateDer::from(der));
        }
    }
    Err(Error::Protocol(
        "no certificate found in PEM input".to_owned(),
    ))
}

/// Load a certificate and private key from PEM text.
#[tracing::instrument(
    level = "info",
    skip(cert_pem, key_pem),
    fields(cert_len = cert_pem.len(), key_len = key_pem.len())
)]
pub fn load_pem(cert_pem: &str, key_pem: &str) -> Result<CertKeyPair> {
    info!(
        cert_len = cert_pem.len(),
        key_len = key_pem.len(),
        "loading certificate and key from PEM"
    );
    let cert = load_cert_pem(cert_pem)?;
    let mut key = None;
    for item in rustls_pemfile::read_all(&mut key_pem.as_bytes())? {
        key = match item {
            rustls_pemfile::Item::PKCS8Key(der) => Some(PrivatePkcs8KeyDer::from(der).into()),
            rustls_pemfile::Item::ECKey(der) => Some(PrivateSec1KeyDer::from(der).into()),
            rustls_pemfile::Item::RSAKey(der) => Some(PrivatePkcs1KeyDer::from(der).into()),
            _ => None,
        };
        if key.is_some() {
            break;
        }
    }
    let key = key.ok_or_else(|| Error::Protocol("no private key found in PEM input".to_owned()))?;
    Ok(CertKeyPair {
        cert,
        key,
        cert_pem: cert_pem.to_owned(),
        key_pem: key_pem.to_owned(),
    })
}

/// Claims carried by a client token.
///
/// `publish` lists the canonical publish specs the token authorizes,
/// in the bracket-grouped form of [`crate::publish::Publish`]'s
/// `Display`. The relay server binds only rules that appear here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenClaims {
    /// Client identity the token was minted for.
    pub sub: String,
    /// Token issuer. The relay requires an exact match.
    pub iss: String,
    /// Intended relay audience. The relay requires an exact match.
    pub aud: String,
    /// Expiry, Unix seconds.
    pub exp: u64,
    /// Issued-at, Unix seconds.
    pub iat: u64,
    /// Unique token id.
    pub jti: String,
    /// Publish specs this token authorizes.
    #[serde(default)]
    pub publish: Vec<String>,
}

/// Default token issuer, shared by minting (`token mint`) and the
/// relay server (`server --token-issuer`).
pub const DEFAULT_TOKEN_ISSUER: &str = "wormhole";

/// Default token audience, shared by minting (`token mint`) and the
/// relay server (`server --token-audience`).
pub const DEFAULT_TOKEN_AUDIENCE: &str = "wormhole-relay";

/// Default hostname for self-signed certificates without explicit names.
pub const DEFAULT_HOSTNAME: &str = "localhost";

/// Verification side of token authentication, held by the relay server.
/// The public key alone verifies tokens; signing stays with whoever
/// mints them.
#[derive(Debug, Clone)]
pub struct TokenConfig {
    /// Ed25519 public key, PEM (`PUBLIC KEY`).
    pub public_key_pem: String,
    pub issuer: String,
    pub audience: String,
}

/// Generate an Ed25519 signing key pair for minting tokens, as
/// `(private_pem, public_pem)`. Keep the private key with the minter;
/// give the relay server only the public key.
#[tracing::instrument(level = "info")]
pub fn generate_signing_key() -> Result<(String, String)> {
    info!("generating Ed25519 signing key pair");
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    Ok((key_pair.serialize_pem(), key_pair.public_key_pem()))
}

/// Build claims for a new token expiring at `expires_at` (Unix seconds).
#[tracing::instrument(
    level = "info",
    skip(subject, issuer, audience, publish),
    fields(subject = %subject, issuer = %issuer, audience = %audience, expires_at)
)]
pub fn new_token_claims(
    subject: &str,
    issuer: &str,
    audience: &str,
    publish: Vec<String>,
    expires_at: u64,
) -> TokenClaims {
    info!(%subject, %issuer, %audience, expires_at, publish = ?publish, "building token claims");
    TokenClaims {
        sub: subject.to_owned(),
        iss: issuer.to_owned(),
        aud: audience.to_owned(),
        exp: expires_at,
        iat: now_unix(),
        jti: new_jti(),
        publish,
    }
}

/// Sign claims into a JWT (EdDSA) with an Ed25519 private key in PEM.
#[tracing::instrument(
    level = "info",
    skip(signing_key_pem, claims),
    fields(
        sub = %claims.sub,
        iss = %claims.iss,
        aud = %claims.aud,
        exp = claims.exp,
        publish_rules = claims.publish.len()
    )
)]
pub fn mint_token(signing_key_pem: &str, claims: &TokenClaims) -> Result<String> {
    info!(sub = %claims.sub, "signing token");
    let key = EncodingKey::from_ed_pem(signing_key_pem.as_bytes())?;
    Ok(encode(&Header::new(Algorithm::EdDSA), claims, &key)?)
}

/// Verify a JWT against the configured public key, issuer, and
/// audience, including expiry.
#[tracing::instrument(
    level = "info",
    skip(token, config),
    fields(issuer = %config.issuer, audience = %config.audience)
)]
pub fn verify_token(token: &str, config: &TokenConfig) -> Result<TokenClaims> {
    info!(issuer = %config.issuer, audience = %config.audience, "verifying token");
    let key = DecodingKey::from_ed_pem(config.public_key_pem.as_bytes())?;
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[&config.issuer]);
    validation.set_audience(&[&config.audience]);
    Ok(decode::<TokenClaims>(token, &key, &validation)?.claims)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn new_jti() -> String {
    let mut bytes = [0u8; 16];
    match std::fs::File::open("/dev/urandom") {
        Ok(mut file) => {
            let _ = file.read_exact(&mut bytes);
        }
        Err(_) => {
            let seed = now_unix().wrapping_mul(0x9e37_79b9_7f4a_7c15);
            bytes[..8].copy_from_slice(&seed.to_le_bytes());
        }
    }
    let mut jti = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        jti.push_str(&format!("{byte:02x}"));
    }
    jti
}

#[allow(deprecated)] // quinn's default rustls-ring feature uses ring; PQ algorithms aren't needed yet
pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Server certificate verifier that accepts any certificate. Used only
/// when the caller opts in to skipping verification; it provides
/// encryption but no peer authentication.
#[derive(Debug)]
pub(crate) struct SkipServerCertVerifier;

impl rustls::client::danger::ServerCertVerifier for SkipServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, RustlsError> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_issued_certificate_pem_round_trip() {
        let ca = generate_ca().unwrap();
        let leaf =
            issue_certificate(&ca, &["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();

        let loaded = load_pem(leaf.cert_pem(), leaf.key_pem()).unwrap();
        assert_eq!(loaded.cert.as_ref(), leaf.cert.as_ref());
        assert_eq!(loaded.cert_pem(), leaf.cert_pem());
        assert_eq!(loaded.key_pem(), leaf.key_pem());

        // An externally loaded CA (as the `key` subcommand loads one)
        // signs the same way as a freshly generated one.
        let loaded_ca = load_pem(ca.cert_pem(), ca.key_pem()).unwrap();
        let leaf2 = issue_certificate(&loaded_ca, &["localhost".to_owned()]).unwrap();
        assert_eq!(
            load_pem(leaf2.cert_pem(), leaf2.key_pem())
                .unwrap()
                .cert
                .as_ref(),
            leaf2.cert.as_ref()
        );

        assert!(load_pem("not a certificate", "not a key").is_err());
    }

    #[test]
    fn token_mint_and_verify() {
        let (private_pem, public_pem) = generate_signing_key().unwrap();
        let config = TokenConfig {
            public_key_pem: public_pem,
            issuer: "wormhole".to_owned(),
            audience: "wormhole-relay".to_owned(),
        };

        let claims = new_token_claims(
            "alice",
            "wormhole",
            "wormhole-relay",
            vec!["[0.0.0.0:8080]:[127.0.0.1:80]/tcp".to_owned()],
            now_unix() + 3600,
        );
        let token = mint_token(&private_pem, &claims).unwrap();
        let verified = verify_token(&token, &config).unwrap();
        assert_eq!(verified.sub, "alice");
        assert_eq!(verified.publish, claims.publish);
        assert_eq!(verified.jti.len(), 32);

        // Expired, tampered, and wrong-audience tokens are rejected.
        let expired = mint_token(
            &private_pem,
            &new_token_claims("alice", "wormhole", "wormhole-relay", vec![], 0),
        )
        .unwrap();
        assert!(verify_token(&expired, &config).is_err());

        let (head, signature) = token.rsplit_once('.').unwrap();
        let first = signature.chars().next().unwrap();
        let flipped = if first == 'A' { 'B' } else { 'A' };
        let tampered = format!("{head}.{flipped}{}", &signature[first.len_utf8()..]);
        assert!(verify_token(&tampered, &config).is_err());

        let wrong_audience = mint_token(
            &private_pem,
            &new_token_claims(
                "alice",
                "wormhole",
                "other-relay",
                vec![],
                now_unix() + 3600,
            ),
        )
        .unwrap();
        assert!(verify_token(&wrong_audience, &config).is_err());
    }
}
