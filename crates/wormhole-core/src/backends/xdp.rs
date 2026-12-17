//! XDP/eBPF forwarding backend (UNIMPLEMENTED)

#[derive(Debug, Clone, Copy)]
pub struct XdpEbpfBackend;

impl XdpEbpfBackend {
    pub fn new() -> Self {
        unimplemented!("XDP/eBPF forwarding backend is not implemented")
    }
}
