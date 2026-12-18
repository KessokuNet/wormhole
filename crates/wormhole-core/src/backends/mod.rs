//! Forwarding backend selection for publish rules.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use enum_dispatch::enum_dispatch;
use quinn::Endpoint;
use thiserror::Error;

use crate::crypto::TokenConfig;
use crate::publish::Publish;

pub mod userspace;
pub mod xdp;

pub use userspace::QuicUserspaceBackend;
pub use xdp::XdpEbpfBackend;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("invalid forwarding backend `{0}` (expected quic-userspace or xdp-ebpf)")]
    InvalidKind(String),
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

/// The forwarding contract every backend implements.
///
/// `enum_dispatch` generates the matching methods on
/// `ForwardingBackend` below, so callers dispatch through the enum
/// with no boxing or vtable overhead.
// The trait is only ever used through that static dispatch, never as
// a `dyn` trait object, so the auto-trait limits of `async fn` in a
// trait do not apply here.
#[allow(async_fn_in_trait)]
#[enum_dispatch]
pub trait ForwardingBackendTrait {
    /// Run the relay server until the endpoint closes. With
    /// `accept_proxy_v2`, each connection to a published TCP listener
    /// and each datagram on a published UDP listener must start with a
    /// PROXY v2 header; the advertised endpoints replace the real
    /// connection endpoints for forwarding.
    async fn run_server(
        self,
        endpoint: Endpoint,
        auth: Option<TokenConfig>,
        default_listen_ip: Option<IpAddr>,
        accept_proxy_v2: bool,
    ) -> crate::error::Result<()>;

    /// Connect to a relay server and forward `rules` to their local
    /// targets, reconnecting with backoff after failures. With
    /// `send_proxy_v2`, each forwarded TCP connection and UDP datagram
    /// is preceded by a PROXY v2 header describing the original
    /// endpoints.
    async fn run_client(
        self,
        endpoint: Endpoint,
        relay_addr: String,
        token: Option<String>,
        rules: Vec<Publish>,
        send_proxy_v2: bool,
    ) -> crate::error::Result<()>;
}

#[derive(Debug, Clone, Copy)]
#[enum_dispatch(ForwardingBackendTrait)]
pub enum ForwardingBackend {
    QuicUserspace(QuicUserspaceBackend),
    XdpEbpf(XdpEbpfBackend),
}

impl ForwardingBackend {
    pub fn new(kind: BackendKind) -> Self {
        match kind {
            BackendKind::QuicUserspace => Self::QuicUserspace(QuicUserspaceBackend),
            BackendKind::XdpEbpf => Self::XdpEbpf(XdpEbpfBackend),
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
            ForwardingBackend::QuicUserspace(_)
        ));
        assert!(matches!(
            ForwardingBackend::new(BackendKind::XdpEbpf),
            ForwardingBackend::XdpEbpf(_)
        ));
        assert_eq!(
            ForwardingBackend::new(BackendKind::XdpEbpf).kind(),
            BackendKind::XdpEbpf
        );
    }

    #[tokio::test]
    #[should_panic(expected = "not implemented")]
    async fn xdp_backend_forwards_to_unimplemented() {
        let backend = ForwardingBackend::new(BackendKind::XdpEbpf);
        let endpoint = crate::quic::client_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
        backend
            .run_server(endpoint, None, None, false)
            .await
            .unwrap();
    }
}
