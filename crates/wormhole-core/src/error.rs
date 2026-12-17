use std::net::SocketAddr;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("failed to generate self-signed certificate")]
    Certificate(#[from] rcgen::Error),

    #[error("invalid TLS configuration")]
    Tls(#[from] rustls::Error),

    #[error("failed to build QUIC configuration")]
    QuicConfig(#[from] compio_quic::crypto::rustls::NoInitialCipherSuite),

    #[error(transparent)]
    Publish(#[from] crate::publish::PublishError),

    #[error("failed to bind QUIC endpoint on {addr}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error("failed to connect to relay server")]
    Connect(#[from] compio_quic::ConnectError),

    #[error("QUIC connection error: {0}")]
    Connection(#[from] compio_quic::ConnectionError),

    #[error("invalid tunnel protocol data: {0}")]
    Protocol(String),

    #[error("invalid token: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),

    #[error("relay server rejected the token: {0}")]
    Unauthorized(String),
}

pub type Result<T> = std::result::Result<T, Error>;
