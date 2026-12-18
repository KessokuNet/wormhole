//! XDP/eBPF forwarding backend (UNIMPLEMENTED)

use std::net::IpAddr;

use quinn::Endpoint;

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
        _accept_proxy_v2: bool,
    ) -> Result<()> {
        unimplemented!("XDP/eBPF forwarding backend is not implemented")
    }

    async fn run_client(
        self,
        _endpoint: Endpoint,
        _relay_addr: String,
        _token: Option<String>,
        _rules: Vec<Publish>,
        _send_proxy_v2: bool,
    ) -> Result<()> {
        unimplemented!("XDP/eBPF forwarding backend is not implemented")
    }
}
