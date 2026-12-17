//! TLS certificates and keys: generation, CA issuance, and PEM loading.
//!
//! The `key` subcommand writes these certificates to files. The relay
//! server serves one with `server_endpoint`; clients trust a CA (or a
//! self-signed server certificate itself) through `client_endpoint`.

use std::fmt;
use std::io::Read as _;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use ml_dsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ml_dsa::{
    Generate, Keypair, MlDsa65, Signature as MlDsaSignature, SignatureEncoding, Signer,
    SigningKey as MlDsaSigningKey, Verifier, VerifyingKey as MlDsaVerifyingKey,
};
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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenClaims {
    /// Client identity the token was minted for.
    pub sub: String,
    /// Token issuer. The relay requires an exact match.
    pub iss: String,
    /// Intended relay audience. The relay requires an exact match.
    pub aud: String,
    /// Expiry, Unix seconds. `None` means the token never expires;
    /// it stays valid until the signing key is rotated.
    pub exp: Option<u64>,
    /// Issued-at, Unix seconds.
    pub iat: u64,
    /// Unique token id.
    pub jti: String,
    /// Structured authorization rules. A `None` field is a wildcard
    /// (any listen IP/port, any protocol, or any target, per field).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<TokenRule>,
    /// Legacy authorization: canonical publish specs. Tokens minted
    /// before structured rules existed carry their rules here and are
    /// still accepted. New tokens leave this empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub publish: Vec<String>,
}

impl TokenClaims {
    /// Whether this token authorizes `rule`, by structured match or
    /// by exact legacy publish string.
    pub fn allows(&self, rule: &crate::publish::Publish) -> bool {
        self.allow.iter().any(|allowed| allowed.matches(rule))
            || self.publish.iter().any(|spec| spec == &rule.to_string())
    }
}

/// One authorization entry in a token. Every field is optional;
/// an absent field matches anything, so an all-absent rule
/// authorizes every forwarded service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRule {
    /// Listen IP, or `None` for any. The unspecified address
    /// (`0.0.0.0` or `::`) also matches any listen IP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_ip: Option<String>,
    /// Listen port, or `None` for any port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    /// `tcp` or `udp`, or `None` for either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Target host, or `None` for any host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host: Option<String>,
    /// Target port, or `None` for any port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_port: Option<u16>,
}

impl TokenRule {
    /// Whether `rule` matches this entry field by field. Absent
    /// fields match anything; an unspecified listen IP matches any
    /// listen IP.
    pub fn matches(&self, rule: &crate::publish::Publish) -> bool {
        if self
            .listen_port
            .is_some_and(|port| port != rule.listen.port())
        {
            return false;
        }
        if self
            .protocol
            .as_deref()
            .is_some_and(|protocol| !protocol.eq_ignore_ascii_case(&rule.protocol.to_string()))
        {
            return false;
        }
        if let Some(ip) = &self.listen_ip {
            match ip.parse::<std::net::IpAddr>() {
                Ok(ip) if !ip.is_unspecified() && ip != rule.listen.ip() => {
                    return false;
                }
                Ok(_) => {}
                Err(_) if ip != "*" => return false,
                Err(_) => {}
            }
        }
        if self
            .target_host
            .as_deref()
            .is_some_and(|host| host != "*" && !hosts_equal(host, &rule.target_host))
        {
            return false;
        }
        if self
            .target_port
            .is_some_and(|port| port != rule.target_port)
        {
            return false;
        }
        true
    }
}

fn hosts_equal(a: &str, b: &str) -> bool {
    match (a.parse::<std::net::IpAddr>(), b.parse::<std::net::IpAddr>()) {
        (Ok(a_ip), Ok(b_ip)) => a_ip == b_ip,
        _ => a.eq_ignore_ascii_case(b),
    }
}

/// Parse one `--allow` rule for `token mint`.
///
/// Grammar:
///
/// ```text
/// $listen[/tcp|udp]                       any target
/// $listen:$target_host:$target_port[/tcp|udp]
/// ```
///
/// `$listen` is a port number or `*` (any port). `$target_host` may
/// be `*` (any host). The protocol defaults to `tcp`.
pub fn parse_allow_rule(spec: &str) -> Result<TokenRule> {
    fn invalid(spec: &str) -> Error {
        Error::Protocol(format!("invalid allow rule `{spec}`"))
    }
    fn parse_port(token: &str, spec: &str) -> Result<u16> {
        match token.parse::<u16>() {
            Ok(0) | Err(_) => Err(invalid(spec)),
            Ok(port) => Ok(port),
        }
    }

    let (base, protocol) = match spec.rsplit_once('/') {
        Some((base, proto)) => {
            let protocol = match proto.to_ascii_lowercase().as_str() {
                "tcp" => "tcp",
                "udp" => "udp",
                _ => return Err(invalid(spec)),
            };
            (base, Some(protocol.to_owned()))
        }
        None => (spec, None),
    };

    let (listen, target_host, target_port) = match base.split_once(':') {
        None => (base, None, None),
        Some((listen, rest)) => {
            let (host, port) = rest.rsplit_once(':').ok_or_else(|| invalid(spec))?;
            (listen, Some(host), Some(port))
        }
    };

    let listen_port = if listen == "*" {
        None
    } else {
        Some(parse_port(listen, spec)?)
    };
    let target_host = target_host.map(|host| {
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if host == "*" {
            None
        } else if host.is_empty() || host.chars().any(|c| c.is_whitespace()) {
            Some(String::new()) // marker, rejected below
        } else {
            Some(host.to_owned())
        }
    });
    let target_host = match target_host {
        Some(Some(host)) if !host.is_empty() => Some(host),
        Some(Some(_)) => return Err(invalid(spec)),
        _ => None,
    };
    let target_port = match target_port {
        Some(port) => Some(parse_port(port, spec)?),
        None => None,
    };

    Ok(TokenRule {
        listen_ip: None,
        listen_port,
        protocol: Some(protocol.unwrap_or_else(|| "tcp".to_owned())),
        target_host,
        target_port,
    })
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
/// The public keys alone verify tokens; signing stays with whoever
/// mints them. One slot per accepted algorithm: the JOSE header
/// `alg` selects the slot, so ML-DSA-65 and legacy Ed25519 tokens
/// can be accepted at the same time during key rotation. A slot
/// left empty rejects tokens of that algorithm.
#[derive(Debug, Clone)]
pub struct TokenConfig {
    /// ML-DSA-65 public key, PEM (`PUBLIC KEY`).
    pub ml_dsa_public_key_pem: Option<String>,
    /// Legacy Ed25519 public key, PEM (`PUBLIC KEY`).
    pub ed25519_public_key_pem: Option<String>,
    pub issuer: String,
    pub audience: String,
}

impl TokenConfig {
    /// Config accepting tokens of one algorithm only.
    pub fn single(alg: TokenAlg, public_key_pem: String, issuer: String, audience: String) -> Self {
        let (ml_dsa_public_key_pem, ed25519_public_key_pem) = match alg {
            TokenAlg::MlDsa65 => (Some(public_key_pem), None),
            TokenAlg::Ed25519 => (None, Some(public_key_pem)),
        };
        Self {
            ml_dsa_public_key_pem,
            ed25519_public_key_pem,
            issuer,
            audience,
        }
    }

    /// Public key PEM configured for `alg`, if any.
    pub fn public_key_pem(&self, alg: TokenAlg) -> Option<&str> {
        match alg {
            TokenAlg::MlDsa65 => self.ml_dsa_public_key_pem.as_deref(),
            TokenAlg::Ed25519 => self.ed25519_public_key_pem.as_deref(),
        }
    }

    /// Check that every configured public key parses as its
    /// algorithm, so a misconfigured slot fails at startup instead
    /// of rejecting every token at runtime.
    pub fn validate(&self) -> Result<()> {
        validate_public_key(TokenAlg::MlDsa65, self.ml_dsa_public_key_pem.as_deref())?;
        validate_public_key(TokenAlg::Ed25519, self.ed25519_public_key_pem.as_deref())
    }
}

fn validate_public_key(alg: TokenAlg, public_key_pem: Option<&str>) -> Result<()> {
    let Some(public_key_pem) = public_key_pem else {
        return Ok(());
    };
    match alg {
        TokenAlg::MlDsa65 => {
            let der = pem_decode_block(public_key_pem)?;
            MlDsaVerifyingKey::<MlDsa65>::from_public_key_der(&der).map_err(|error| {
                Error::Protocol(format!("ML-DSA-65 public key is not valid: {error}"))
            })?;
        }
        TokenAlg::Ed25519 => {
            DecodingKey::from_ed_pem(public_key_pem.as_bytes())?;
        }
    }
    Ok(())
}

/// Signing algorithm for client tokens.
///
/// `MlDsa65` (FIPS 204, post-quantum) is the default for new tokens.
/// `Ed25519` remains accepted when verifying, so tokens minted
/// before the switch keep working during rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TokenAlg {
    #[default]
    MlDsa65,
    Ed25519,
}

impl TokenAlg {
    /// JOSE `alg` header value for this algorithm.
    pub fn as_str(&self) -> &'static str {
        match self {
            TokenAlg::MlDsa65 => "ML-DSA-65",
            TokenAlg::Ed25519 => "EdDSA",
        }
    }

    /// Parse a JOSE `alg` header value. Anything outside the
    /// allowlist is rejected, so algorithm confusion cannot downgrade
    /// verification to an algorithm the server did not intend.
    pub fn from_jose_str(alg: &str) -> Option<Self> {
        match alg {
            "ML-DSA-65" => Some(TokenAlg::MlDsa65),
            "EdDSA" => Some(TokenAlg::Ed25519),
            _ => None,
        }
    }
}

impl fmt::Display for TokenAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TokenAlg {
    type Err = String;

    /// Parse a CLI algorithm name: `ML-DSA-65` (the default) or
    /// `EdDSA` for legacy keys. Case-insensitive; `ed25519` is
    /// accepted as a name for `EdDSA`.
    fn from_str(alg: &str) -> std::result::Result<Self, Self::Err> {
        if alg.eq_ignore_ascii_case("ML-DSA-65") {
            Ok(TokenAlg::MlDsa65)
        } else if alg.eq_ignore_ascii_case("EdDSA") || alg.eq_ignore_ascii_case("ed25519") {
            Ok(TokenAlg::Ed25519)
        } else {
            Err(format!(
                "unknown token signing algorithm `{alg}` (expected ML-DSA-65 or EdDSA)"
            ))
        }
    }
}

/// Generate a signing key pair for minting tokens, as
/// `(private_pem, public_pem)`. Defaults to ML-DSA-65. Keep the
/// private key with the minter; give the relay server only the
/// public key.
#[tracing::instrument(level = "info")]
pub fn generate_signing_key() -> Result<(String, String)> {
    generate_signing_key_for(TokenAlg::MlDsa65)
}

/// Generate a signing key pair for one specific algorithm.
#[tracing::instrument(level = "info", skip(alg), fields(alg = %alg))]
pub fn generate_signing_key_for(alg: TokenAlg) -> Result<(String, String)> {
    info!(%alg, "generating signing key pair");
    match alg {
        TokenAlg::MlDsa65 => {
            let signing_key = MlDsaSigningKey::<MlDsa65>::generate();
            let private_der = signing_key.to_pkcs8_der().map_err(|error| {
                Error::Protocol(format!("ML-DSA private key encoding failed: {error}"))
            })?;
            let public_der = signing_key
                .verifying_key()
                .to_public_key_der()
                .map_err(|error| {
                    Error::Protocol(format!("ML-DSA public key encoding failed: {error}"))
                })?;
            Ok((
                pem_encode_block("PRIVATE KEY", private_der.as_bytes()),
                pem_encode_block("PUBLIC KEY", public_der.as_bytes()),
            ))
        }
        TokenAlg::Ed25519 => {
            let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
            Ok((key_pair.serialize_pem(), key_pair.public_key_pem()))
        }
    }
}

/// Build claims for a new token. `expires_at` of `None` mints a
/// token that never expires.
#[tracing::instrument(
    level = "info",
    skip(subject, issuer, audience, allow),
    fields(subject = %subject, issuer = %issuer, audience = %audience, expires_at = ?expires_at, allow_rules = allow.len())
)]
pub fn new_token_claims(
    subject: &str,
    issuer: &str,
    audience: &str,
    allow: Vec<TokenRule>,
    expires_at: Option<u64>,
) -> TokenClaims {
    info!(%subject, %issuer, %audience, expires_at = ?expires_at, allow_rules = allow.len(), "building token claims");
    TokenClaims {
        sub: subject.to_owned(),
        iss: issuer.to_owned(),
        aud: audience.to_owned(),
        exp: expires_at,
        iat: now_unix(),
        jti: new_jti(),
        allow,
        publish: Vec::new(),
    }
}

/// Sign claims into a JWT with the given algorithm and a signing
/// key in PEM (`ML-DSA-65` keys are PKCS#8, Ed25519 keys as produced
/// by `generate_signing_key_for`).
#[tracing::instrument(
    level = "info",
    skip(signing_key_pem, claims),
    fields(
        sub = %claims.sub,
        iss = %claims.iss,
        aud = %claims.aud,
        exp = ?claims.exp,
        alg = %alg,
        allow_rules = claims.allow.len(),
        legacy_rules = claims.publish.len()
    )
)]
pub fn mint_token(signing_key_pem: &str, claims: &TokenClaims, alg: TokenAlg) -> Result<String> {
    info!(sub = %claims.sub, %alg, "signing token");
    match alg {
        TokenAlg::Ed25519 => {
            let key = EncodingKey::from_ed_pem(signing_key_pem.as_bytes())?;
            Ok(encode(&Header::new(Algorithm::EdDSA), claims, &key)?)
        }
        TokenAlg::MlDsa65 => mint_token_ml_dsa(signing_key_pem, claims),
    }
}

fn mint_token_ml_dsa(signing_key_pem: &str, claims: &TokenClaims) -> Result<String> {
    let signing_key_der = pem_decode_block(signing_key_pem)?;
    let signing_key = MlDsaSigningKey::<MlDsa65>::from_pkcs8_der(&signing_key_der)
        .map_err(|error| Error::Protocol(format!("invalid ML-DSA signing key: {error}")))?;
    let header = r#"{"typ":"JWT","alg":"ML-DSA-65"}"#;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.as_bytes()),
        URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(claims)
                .map_err(|error| Error::Protocol(format!("claims encoding failed: {error}")))?,
        )
    );
    let signature = signing_key
        .try_sign(signing_input.as_bytes())
        .map_err(|error| Error::Protocol(format!("ML-DSA signing failed: {error}")))?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    ))
}

fn invalid_token_error() -> Error {
    Error::Jwt(jsonwebtoken::errors::ErrorKind::InvalidToken.into())
}

/// Verify a JWT against the configured public keys, issuer, and
/// audience. The algorithm is read from the JOSE header and must be
/// on the allowlist (`ML-DSA-65` or legacy `EdDSA`); the slot for
/// that algorithm must be configured or verification fails.
/// Expiry is enforced when the token carries an `exp`; a token
/// without one never expires.
#[tracing::instrument(
    level = "info",
    skip(token, config),
    fields(issuer = %config.issuer, audience = %config.audience)
)]
pub fn verify_token(token: &str, config: &TokenConfig) -> Result<TokenClaims> {
    info!(issuer = %config.issuer, audience = %config.audience, "verifying token");
    match token_alg(token)? {
        TokenAlg::Ed25519 => verify_token_ed25519(token, config),
        TokenAlg::MlDsa65 => verify_token_ml_dsa(token, config),
    }
}

fn token_alg(token: &str) -> Result<TokenAlg> {
    let header_b64 = token.split('.').next().ok_or_else(invalid_token_error)?;
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| invalid_token_error())?;
    let header: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|_| invalid_token_error())?;
    let alg = header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(invalid_token_error)?;
    TokenAlg::from_jose_str(alg).ok_or_else(invalid_token_error)
}

fn verify_token_ed25519(token: &str, config: &TokenConfig) -> Result<TokenClaims> {
    let public_key_pem = config
        .public_key_pem(TokenAlg::Ed25519)
        .ok_or_else(invalid_token_error)?;
    let key = DecodingKey::from_ed_pem(public_key_pem.as_bytes())?;
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[&config.issuer]);
    validation.set_audience(&[&config.audience]);
    // `exp` is optional in our tokens (null means never expires), so
    // do not require it and check it manually below.
    validation.required_spec_claims.remove("exp");
    validation.validate_exp = false;
    let claims = decode::<TokenClaims>(token, &key, &validation)?.claims;
    check_expiry(&claims)?;
    Ok(claims)
}

fn verify_token_ml_dsa(token: &str, config: &TokenConfig) -> Result<TokenClaims> {
    let (signing_input, signature_b64) = token.rsplit_once('.').ok_or_else(invalid_token_error)?;
    let public_key_pem = config
        .public_key_pem(TokenAlg::MlDsa65)
        .ok_or_else(invalid_token_error)?;
    let public_key_der = pem_decode_block(public_key_pem)?;
    let verifying_key = MlDsaVerifyingKey::<MlDsa65>::from_public_key_der(&public_key_der)
        .map_err(|error| Error::Protocol(format!("invalid ML-DSA public key: {error}")))?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| invalid_token_error())?;
    let encoded: &ml_dsa::EncodedSignature<MlDsa65> = signature_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::Jwt(jsonwebtoken::errors::ErrorKind::InvalidSignature.into()))?;
    let signature = MlDsaSignature::<MlDsa65>::decode(encoded)
        .ok_or_else(|| Error::Jwt(jsonwebtoken::errors::ErrorKind::InvalidSignature.into()))?;
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| Error::Jwt(jsonwebtoken::errors::ErrorKind::InvalidSignature.into()))?;

    let payload_b64 = signing_input
        .split('.')
        .nth(1)
        .ok_or_else(invalid_token_error)?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| invalid_token_error())?;
    let claims: TokenClaims =
        serde_json::from_slice(&payload).map_err(|_| invalid_token_error())?;
    if claims.iss != config.issuer {
        return Err(Error::Jwt(
            jsonwebtoken::errors::ErrorKind::InvalidIssuer.into(),
        ));
    }
    if claims.aud != config.audience {
        return Err(Error::Jwt(
            jsonwebtoken::errors::ErrorKind::InvalidAudience.into(),
        ));
    }
    check_expiry(&claims)?;
    Ok(claims)
}

fn check_expiry(claims: &TokenClaims) -> Result<()> {
    if claims.exp.is_some_and(|exp| exp <= now_unix()) {
        return Err(Error::Jwt(
            jsonwebtoken::errors::ErrorKind::ExpiredSignature.into(),
        ));
    }
    Ok(())
}

fn pem_encode_block(label: &str, der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

fn pem_decode_block(pem: &str) -> Result<Vec<u8>> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|error| Error::Protocol(format!("invalid PEM encoding: {error}")))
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

#[allow(deprecated)] // compio-quic's default ring feature enables quinn-proto's rustls-ring; PQ algorithms aren't needed yet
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
        // The default signing key is ML-DSA-65.
        let (private_pem, public_pem) = generate_signing_key().unwrap();
        // A legacy Ed25519 pair, for the rotation test below.
        let (legacy_private_pem, legacy_public_pem) =
            generate_signing_key_for(TokenAlg::Ed25519).unwrap();
        let config = TokenConfig {
            ml_dsa_public_key_pem: Some(public_pem),
            ed25519_public_key_pem: Some(legacy_public_pem),
            issuer: "wormhole".to_owned(),
            audience: "wormhole-relay".to_owned(),
        };
        config.validate().unwrap();
        // A key in the wrong slot fails validation at startup.
        let wrong_slot = TokenConfig {
            ml_dsa_public_key_pem: Some(generate_signing_key_for(TokenAlg::Ed25519).unwrap().1),
            ed25519_public_key_pem: None,
            issuer: "wormhole".to_owned(),
            audience: "wormhole-relay".to_owned(),
        };
        assert!(wrong_slot.validate().is_err());

        let claims = new_token_claims(
            "alice",
            "wormhole",
            "wormhole-relay",
            vec![parse_allow_rule("8080:127.0.0.1:80").unwrap()],
            Some(now_unix() + 3600),
        );
        let token = mint_token(&private_pem, &claims, TokenAlg::MlDsa65).unwrap();
        // The JOSE header names the algorithm.
        let header_b64 = token.split('.').next().unwrap();
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
        assert_eq!(header["alg"], "ML-DSA-65");
        let verified = verify_token(&token, &config).unwrap();
        assert_eq!(verified.sub, "alice");
        assert_eq!(verified.allow, claims.allow);
        assert_eq!(verified.exp, claims.exp);
        assert_eq!(verified.jti.len(), 32);

        // Expired, tampered, and wrong-audience tokens are rejected.
        let expired = mint_token(
            &private_pem,
            &new_token_claims("alice", "wormhole", "wormhole-relay", vec![], Some(0)),
            TokenAlg::MlDsa65,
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
                Some(now_unix() + 3600),
            ),
            TokenAlg::MlDsa65,
        )
        .unwrap();
        assert!(verify_token(&wrong_audience, &config).is_err());

        // A token with no expiry verifies and reports exp as None.
        let never = mint_token(
            &private_pem,
            &new_token_claims("alice", "wormhole", "wormhole-relay", vec![], None),
            TokenAlg::MlDsa65,
        )
        .unwrap();
        assert_eq!(verify_token(&never, &config).unwrap().exp, None);

        // Legacy Ed25519 tokens still verify against the Ed25519
        // slot, including no-expiry tokens minted before the switch.
        let legacy = mint_token(
            &legacy_private_pem,
            &new_token_claims("alice", "wormhole", "wormhole-relay", vec![], None),
            TokenAlg::Ed25519,
        )
        .unwrap();
        assert_eq!(verify_token(&legacy, &config).unwrap().sub, "alice");

        // An ML-DSA token does not verify against an Ed25519-only
        // config, and vice versa.
        let ed_only = TokenConfig::single(
            TokenAlg::Ed25519,
            config.ed25519_public_key_pem.clone().unwrap(),
            "wormhole".to_owned(),
            "wormhole-relay".to_owned(),
        );
        assert!(verify_token(&token, &ed_only).is_err());
        assert!(verify_token(&legacy, &config).is_ok());
        let ml_only = TokenConfig::single(
            TokenAlg::MlDsa65,
            config.ml_dsa_public_key_pem.clone().unwrap(),
            "wormhole".to_owned(),
            "wormhole-relay".to_owned(),
        );
        assert!(verify_token(&legacy, &ml_only).is_err());
    }

    #[test]
    fn allow_rule_parsing_and_matching() {
        use crate::publish::Publish;

        let rule = |listen_port: Option<u16>,
                    protocol: Option<&str>,
                    target_host: Option<&str>,
                    target_port: Option<u16>| TokenRule {
            listen_ip: None,
            listen_port,
            protocol: protocol.map(str::to_owned),
            target_host: target_host.map(str::to_owned),
            target_port,
        };
        let cases = [
            (
                "25565:192.168.1.37:25565",
                rule(Some(25565), Some("tcp"), Some("192.168.1.37"), Some(25565)),
            ),
            ("5353/udp", rule(Some(5353), Some("udp"), None, None)),
            ("25565", rule(Some(25565), Some("tcp"), None, None)),
            ("*", rule(None, Some("tcp"), None, None)),
            ("*/udp", rule(None, Some("udp"), None, None)),
            ("8080:*:80", rule(Some(8080), Some("tcp"), None, Some(80))),
        ];
        for (spec, want) in cases {
            assert_eq!(parse_allow_rule(spec).unwrap(), want, "{spec}");
        }
        for spec in [
            "",
            "0",
            "99999",
            "abc",
            "8080:host",
            "8080:host:0",
            "8080/foo",
        ] {
            assert!(parse_allow_rule(spec).is_err(), "{spec}");
        }

        let publish = |spec: &str| spec.parse::<Publish>().unwrap();
        let exact = parse_allow_rule("25565:192.168.1.37:25565").unwrap();
        assert!(exact.matches(&publish("25565:192.168.1.37:25565")));
        assert!(!exact.matches(&publish("25565:127.0.0.1:25565")));
        assert!(!exact.matches(&publish("25565:192.168.1.37:25566")));
        assert!(!exact.matches(&publish("25565:192.168.1.37:25565/udp")));

        let any_target = parse_allow_rule("25565").unwrap();
        assert!(any_target.matches(&publish("25565:10.0.0.9:9999")));

        let any_port = parse_allow_rule("*").unwrap();
        assert!(any_port.matches(&publish("8080:127.0.0.1:80")));
        assert!(!any_port.matches(&publish("8080:127.0.0.1:80/udp")));

        // A token rule with an unspecified listen IP matches any
        // requested listen IP (e.g. after server-side defaulting).
        let wildcard_listen = TokenRule {
            listen_ip: Some("0.0.0.0".to_owned()),
            listen_port: Some(8080),
            protocol: Some("tcp".to_owned()),
            target_host: Some("127.0.0.1".to_owned()),
            target_port: Some(80),
        };
        assert!(wildcard_listen.matches(&publish("127.0.0.1:8080:127.0.0.1:80")));

        // Legacy publish strings still authorize via TokenClaims::allows.
        let mut legacy = new_token_claims("alice", "wormhole", "wormhole-relay", vec![], None);
        legacy.publish = vec!["[0.0.0.0:8080]:[127.0.0.1:80]/tcp".to_owned()];
        assert!(legacy.allows(&publish("8080:127.0.0.1:80")));
        assert!(!legacy.allows(&publish("8080:127.0.0.1:81")));
    }
}
