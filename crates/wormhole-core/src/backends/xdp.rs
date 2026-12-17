//! XDP/eBPF forwarding backend (UNIMPLEMENTED)

use std::net::IpAddr;

use compio_quic::Endpoint;

use super::ForwardingBackendTrait;
use crate::crypto::TokenConfig;
use crate::error::Result;
use crate::publish::Publish;

#[derive(Debug, Clone, Copy)]
pub struct XdpEbpfBackend;

impl ForwardingBackendTrait for XdpEbpfBackend {
    async fn run_server(
        self,
        _endpoint: Endpoint,
        _auth: Option<TokenConfig>,
        _default_listen_ip: Option<IpAddr>,
    ) -> Result<()> {
        unimplemented!("XDP/eBPF forwarding backend is not implemented")
    }

    async fn run_client(
        self,
        _endpoint: Endpoint,
        _relay_addr: String,
        _token: Option<String>,
        _rules: Vec<Publish>,
    ) -> Result<()> {
        unimplemented!("XDP/eBPF forwarding backend is not implemented")
    }
}
