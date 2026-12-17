//! Forwarding backend selection for publish rules.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;

pub mod userspace;
pub mod xdp;

pub use userspace::QuicUserspaceBackend;
pub use xdp::XdpEbpfBackend;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("invalid forwarding backend `{0}` (expected quic-userspace or xdp-ebpf)")]
    InvalidKind(String),

    #[error("forwarding backend `{0}` is unsupported")]
    Unsupported(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendKind {
    #[default]
    QuicUserspace,
    XdpEbpf,
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BackendKind::QuicUserspace => "quic-userspace",
            BackendKind::XdpEbpf => "xdp-ebpf",
        })
    }
}

impl FromStr for BackendKind {
    type Err = BackendError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "quic-userspace" => Ok(BackendKind::QuicUserspace),
            "xdp-ebpf" => Ok(BackendKind::XdpEbpf),
            _ => Err(BackendError::InvalidKind(s.to_owned())),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ForwardingBackend {
    QuicUserspace(QuicUserspaceBackend),
    XdpEbpf(XdpEbpfBackend),
}

impl ForwardingBackend {
    pub fn new(kind: BackendKind) -> Result<Self, BackendError> {
        match kind {
            BackendKind::QuicUserspace => Ok(Self::QuicUserspace(QuicUserspaceBackend)),
            BackendKind::XdpEbpf => Err(BackendError::Unsupported(kind.to_string())),
        }
    }

    pub fn kind(&self) -> BackendKind {
        match self {
            Self::QuicUserspace(_) => BackendKind::QuicUserspace,
            Self::XdpEbpf(_) => BackendKind::XdpEbpf,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_round_trip() {
        for (name, kind) in [
            ("quic-userspace", BackendKind::QuicUserspace),
            ("xdp-ebpf", BackendKind::XdpEbpf),
        ] {
            assert_eq!(name.parse::<BackendKind>().unwrap(), kind);
            assert_eq!(kind.to_string(), name);
        }
        assert!("bogus".parse::<BackendKind>().is_err());
    }

    #[test]
    fn new_backend() {
        assert!(matches!(
            ForwardingBackend::new(BackendKind::QuicUserspace),
            Ok(ForwardingBackend::QuicUserspace(_))
        ));
        assert!(matches!(
            ForwardingBackend::new(BackendKind::XdpEbpf),
            Err(BackendError::Unsupported(_))
        ));
    }
}
