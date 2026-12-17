use std::net::SocketAddr;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("failed to generate self-signed certificate")]
    Certificate(#[from] rcgen::Error),

    #[error("invalid TLS configuration")]
    Tls(#[from] rustls::Error),

    #[error("failed to build QUIC configuration")]
    QuicConfig(#[from] quinn::crypto::rustls::NoInitialCipherSuite),

    #[error(transparent)]
    Publish(#[from] crate::publish::PublishError),

    #[error("failed to bind QUIC endpoint on {addr}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
}

pub type Result<T> = std::result::Result<T, Error>;
