//! PROXY protocol version 2 (binary) headers.
//!
//! A PROXY v2 header prepends source and destination endpoints to a
//! stream or a datagram. The relay server strips headers it accepts on
//! published ports and carries the advertised endpoints through the
//! tunnel. The client emits a fresh header when it dials a local
//! service for a forwarded connection. See
//! <https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt> for
//! the full specification.
//!
//! This module generates headers with no TLV vectors. Parsing skips
//! TLV vectors: framing is validated, and a CRC32C vector is verified
//! when present, but no vector is forwarded. The address block helpers
//! are shared with the tunnel datagram header in [`crate::protocol`],
//! which stores the same endpoints in binary form.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Fixed 12-byte signature that opens every version 2 header.
pub const SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Length of the fixed part of a version 2 header, before the address
/// block and any TLV vectors.
pub const FIXED_HEADER_LEN: usize = 16;

/// Time to wait for a complete PROXY v2 header at the start of an
/// accepted connection. The specification recommends at least three
/// seconds, to cover a TCP retransmit.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

const ADDRESS_LEN_IPV4: usize = 12;
const ADDRESS_LEN_IPV6: usize = 36;
const ADDRESS_LEN_UNIX: usize = 216;

const FAMILY_UNSPEC: u8 = 0x0;
const FAMILY_INET: u8 = 0x1;
const FAMILY_INET6: u8 = 0x2;
const FAMILY_UNIX: u8 = 0x3;

const TRANSPORT_STREAM: u8 = 0x1;
const TRANSPORT_DATAGRAM: u8 = 0x2;

const COMMAND_LOCAL: u8 = 0x0;
const COMMAND_PROXY: u8 = 0x1;

const TLV_CRC32C: u8 = 0x03;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProxyError {
    #[error("invalid PROXY v2 signature")]
    InvalidSignature,
    #[error("unsupported PROXY protocol version byte {0:#04x}")]
    UnsupportedVersion(u8),
    #[error("unsupported PROXY v2 command byte {0:#04x}")]
    UnsupportedCommand(u8),
    #[error("invalid PROXY v2 address family byte {0:#04x}")]
    InvalidFamily(u8),
    #[error("invalid PROXY v2 transport byte {0:#04x}")]
    InvalidTransport(u8),
    #[error("truncated PROXY v2 header")]
    Truncated,
    #[error("PROXY v2 length {0} is too short for its address family")]
    InvalidLength(u16),
    #[error("invalid PROXY v2 TLV vector")]
    InvalidTlv,
    #[error("PROXY v2 CRC32C mismatch")]
    CrcMismatch,
}

#[derive(Debug, Error)]
pub enum ReadHeaderError {
    #[error(transparent)]
    Proxy(#[from] ProxyError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("timed out waiting for PROXY v2 header")]
    Timeout,
}

/// Transport protocol of the forwarded connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Stream,
    Datagram,
}

impl Transport {
    fn code(self) -> u8 {
        match self {
            Transport::Stream => TRANSPORT_STREAM,
            Transport::Datagram => TRANSPORT_DATAGRAM,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            TRANSPORT_STREAM => Some(Transport::Stream),
            TRANSPORT_DATAGRAM => Some(Transport::Datagram),
            _ => None,
        }
    }
}

/// A parsed PROXY v2 header. The `Option` fields are `None` when the
/// sender asked the receiver to use the connection's real endpoints:
/// the LOCAL command, an unspecified family or transport, and AF_UNIX
/// addresses (wormhole endpoints are IP socket addresses).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ParsedHeader {
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    pub transport: Option<Transport>,
}

/// Encode a PROXY v2 header for a forwarded connection from `source`
/// to `destination`, with no TLV vectors. A mixed IPv4/IPv6 pair is
/// encoded as IPv6, with the IPv4 endpoint in IPv4-mapped form.
pub fn encode_v2_header(
    source: SocketAddr,
    destination: SocketAddr,
    transport: Transport,
) -> Vec<u8> {
    let block = encode_address_block(source, destination, transport);
    let mut out = Vec::with_capacity(FIXED_HEADER_LEN + block.len());
    out.extend_from_slice(&SIGNATURE);
    out.push(0x21);
    out.push(block[0]);
    // The length counts the bytes after the fixed header, which
    // excludes the family byte already written above.
    out.extend_from_slice(&((block.len() - 1) as u16).to_be_bytes());
    out.extend_from_slice(&block[1..]);
    out
}

/// Encode endpoints as a PROXY v2 address block: one family and
/// transport byte, then the address block for that family.
pub fn encode_address_block(
    source: SocketAddr,
    destination: SocketAddr,
    transport: Transport,
) -> Vec<u8> {
    let (src_ip, dst_ip) = ip_pair(source.ip(), destination.ip());
    let mut out = Vec::new();
    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            out.push((FAMILY_INET << 4) | transport.code());
            out.extend_from_slice(&src.octets());
            out.extend_from_slice(&dst.octets());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            out.push((FAMILY_INET6 << 4) | transport.code());
            out.extend_from_slice(&src.octets());
            out.extend_from_slice(&dst.octets());
        }
        _ => unreachable!("ip_pair returns a single family"),
    }
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(&destination.port().to_be_bytes());
    out
}

/// Decode an address block from [`encode_address_block`]. Returns the
/// endpoints, the transport, and the number of bytes consumed.
pub fn decode_address_block(bytes: &[u8]) -> Option<(SocketAddr, SocketAddr, Transport, usize)> {
    let family_byte = *bytes.first()?;
    let transport = Transport::from_code(family_byte & 0x0F)?;
    match family_byte >> 4 {
        FAMILY_INET => {
            let block = bytes.get(1..1 + ADDRESS_LEN_IPV4)?;
            let src = Ipv4Addr::new(block[0], block[1], block[2], block[3]);
            let dst = Ipv4Addr::new(block[4], block[5], block[6], block[7]);
            let src_port = u16::from_be_bytes(block[8..10].try_into().ok()?);
            let dst_port = u16::from_be_bytes(block[10..12].try_into().ok()?);
            Some((
                SocketAddr::new(IpAddr::V4(src), src_port),
                SocketAddr::new(IpAddr::V4(dst), dst_port),
                transport,
                1 + ADDRESS_LEN_IPV4,
            ))
        }
        FAMILY_INET6 => {
            let block = bytes.get(1..1 + ADDRESS_LEN_IPV6)?;
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&block[0..16]).ok()?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&block[16..32]).ok()?);
            let src_port = u16::from_be_bytes(block[32..34].try_into().ok()?);
            let dst_port = u16::from_be_bytes(block[34..36].try_into().ok()?);
            Some((
                SocketAddr::new(IpAddr::V6(src), src_port),
                SocketAddr::new(IpAddr::V6(dst), dst_port),
                transport,
                1 + ADDRESS_LEN_IPV6,
            ))
        }
        _ => None,
    }
}

/// Parse a PROXY v2 header at the start of `bytes`. Returns the
/// parsed header and the number of header bytes consumed, so callers
/// can slice off any payload that follows in the same buffer.
pub fn parse_v2_header(bytes: &[u8]) -> Result<(ParsedHeader, usize), ProxyError> {
    let fixed = parse_fixed_header(bytes)?;
    let total = FIXED_HEADER_LEN + fixed.len as usize;
    let header = bytes.get(..total).ok_or(ProxyError::Truncated)?;

    if fixed.command == COMMAND_LOCAL {
        return Ok((ParsedHeader::default(), total));
    }

    let body = &header[FIXED_HEADER_LEN..];
    let (address_len, source, destination) = match fixed.family {
        FAMILY_UNSPEC => (0, None, None),
        FAMILY_INET => {
            let block = body
                .get(..ADDRESS_LEN_IPV4)
                .ok_or(ProxyError::InvalidLength(fixed.len))?;
            let src = Ipv4Addr::new(block[0], block[1], block[2], block[3]);
            let dst = Ipv4Addr::new(block[4], block[5], block[6], block[7]);
            let src_port = u16::from_be_bytes(block[8..10].try_into().expect("port"));
            let dst_port = u16::from_be_bytes(block[10..12].try_into().expect("port"));
            let src = SocketAddr::new(IpAddr::V4(src), src_port);
            let dst = SocketAddr::new(IpAddr::V4(dst), dst_port);
            (ADDRESS_LEN_IPV4, Some(src), Some(dst))
        }
        FAMILY_INET6 => {
            let block = body
                .get(..ADDRESS_LEN_IPV6)
                .ok_or(ProxyError::InvalidLength(fixed.len))?;
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&block[0..16]).expect("ipv6"));
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&block[16..32]).expect("ipv6"));
            let src_port = u16::from_be_bytes(block[32..34].try_into().expect("port"));
            let dst_port = u16::from_be_bytes(block[34..36].try_into().expect("port"));
            let src = SocketAddr::new(IpAddr::V6(src), src_port);
            let dst = SocketAddr::new(IpAddr::V6(dst), dst_port);
            (ADDRESS_LEN_IPV6, Some(src), Some(dst))
        }
        FAMILY_UNIX => {
            if fixed.len < ADDRESS_LEN_UNIX as u16 {
                return Err(ProxyError::InvalidLength(fixed.len));
            }
            (ADDRESS_LEN_UNIX, None, None)
        }
        _ => unreachable!("parse_fixed_header rejects other families"),
    };

    validate_tlvs(header, FIXED_HEADER_LEN + address_len)?;

    let transport = match fixed.transport_code {
        TRANSPORT_STREAM => Some(Transport::Stream),
        TRANSPORT_DATAGRAM => Some(Transport::Datagram),
        _ => None,
    };
    let parsed = ParsedHeader {
        source,
        destination,
        transport: if source.is_some() { transport } else { None },
    };
    Ok((parsed, total))
}

/// Read one PROXY v2 header from a stream, waiting at most `timeout`
/// for the complete header. Only the header bytes are consumed, so
/// payload that arrives coalesced after the header stays unread.
pub async fn read_v2_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<ParsedHeader, ReadHeaderError> {
    let read = async {
        let mut fixed = [0u8; FIXED_HEADER_LEN];
        reader.read_exact(&mut fixed).await?;
        let parsed_fixed = parse_fixed_header(&fixed)?;
        let mut rest = vec![0u8; parsed_fixed.len as usize];
        reader.read_exact(&mut rest).await?;
        let mut whole = fixed.to_vec();
        whole.extend_from_slice(&rest);
        Ok::<ParsedHeader, ReadHeaderError>(parse_v2_header(&whole)?.0)
    };
    match tokio::time::timeout(timeout, read).await {
        Ok(result) => result,
        Err(_) => Err(ReadHeaderError::Timeout),
    }
}

struct FixedHeader {
    command: u8,
    family: u8,
    transport_code: u8,
    len: u16,
}

fn parse_fixed_header(bytes: &[u8]) -> Result<FixedHeader, ProxyError> {
    let fixed = bytes.get(..FIXED_HEADER_LEN).ok_or(ProxyError::Truncated)?;
    if fixed[..12] != SIGNATURE {
        return Err(ProxyError::InvalidSignature);
    }
    let ver_cmd = fixed[12];
    if ver_cmd >> 4 != 0x2 {
        return Err(ProxyError::UnsupportedVersion(ver_cmd));
    }
    let command = ver_cmd & 0x0F;
    if command > COMMAND_PROXY {
        return Err(ProxyError::UnsupportedCommand(ver_cmd));
    }
    let family_byte = fixed[13];
    let family = family_byte >> 4;
    if family > FAMILY_UNIX {
        return Err(ProxyError::InvalidFamily(family_byte));
    }
    let transport_code = family_byte & 0x0F;
    if transport_code > TRANSPORT_DATAGRAM {
        return Err(ProxyError::InvalidTransport(family_byte));
    }
    Ok(FixedHeader {
        command,
        family,
        transport_code,
        len: u16::from_be_bytes(fixed[14..16].try_into().expect("fixed slice")),
    })
}

/// Map a source and destination IP pair onto one family for encoding.
/// A pair with one IPv4 endpoint uses IPv6, with that endpoint in
/// IPv4-mapped form.
fn ip_pair(source: IpAddr, destination: IpAddr) -> (IpAddr, IpAddr) {
    fn mapped(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
            IpAddr::V6(v6) => IpAddr::V6(v6),
        }
    }
    match (source, destination) {
        (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => {
            (mapped(source), mapped(destination))
        }
        pair => pair,
    }
}

/// Validate the TLV vectors in `header` starting at `offset`. Vector
/// framing must be exact, and a CRC32C vector must match the header
/// with its own value field zeroed.
fn validate_tlvs(header: &[u8], mut offset: usize) -> Result<(), ProxyError> {
    while offset < header.len() {
        let tlv = header.get(offset..).ok_or(ProxyError::InvalidTlv)?;
        if tlv.len() < 3 {
            return Err(ProxyError::InvalidTlv);
        }
        let value_len = u16::from_be_bytes(tlv[1..3].try_into().expect("tlv length")) as usize;
        let value_start = offset + 3;
        let value_end = value_start
            .checked_add(value_len)
            .ok_or(ProxyError::InvalidTlv)?;
        tlv.get(..3 + value_len).ok_or(ProxyError::InvalidTlv)?;
        if tlv[0] == TLV_CRC32C {
            if value_len != 4 {
                return Err(ProxyError::InvalidTlv);
            }
            let expected =
                u32::from_be_bytes(header[value_start..value_end].try_into().expect("crc"));
            let mut zeroed = header.to_vec();
            zeroed[value_start..value_end].fill(0);
            if crc32c(&zeroed) != expected {
                return Err(ProxyError::CrcMismatch);
            }
        }
        offset = value_end;
    }
    Ok(())
}

/// CRC-32C (Castagnoli), as used by the CRC32C TLV. Bitwise on
/// purpose: headers are a few hundred bytes at most.
fn crc32c(bytes: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket(addr: &str) -> SocketAddr {
        addr.parse().unwrap()
    }

    fn raw_header(ver_cmd: u8, family_byte: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&SIGNATURE);
        out.push(ver_cmd);
        out.push(family_byte);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn address_block(source: SocketAddr, destination: SocketAddr, transport: Transport) -> Vec<u8> {
        encode_address_block(source, destination, transport)[1..].to_vec()
    }

    fn with_tlv(mut header: Vec<u8>, tlv: &[u8]) -> Vec<u8> {
        let len = u16::from_be_bytes(header[14..16].try_into().unwrap()) + tlv.len() as u16;
        header[14..16].copy_from_slice(&len.to_be_bytes());
        header.extend_from_slice(tlv);
        header
    }

    #[test]
    fn crc32c_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn round_trip() {
        let cases = [
            (
                socket("192.0.2.1:56324"),
                socket("198.51.100.7:443"),
                Transport::Stream,
            ),
            (
                socket("192.0.2.1:53"),
                socket("198.51.100.7:5353"),
                Transport::Datagram,
            ),
            (
                socket("[2001:db8::1]:56324"),
                socket("[2001:db8::2]:443"),
                Transport::Stream,
            ),
            (
                socket("[2001:db8::1]:53"),
                socket("[2001:db8::2]:5353"),
                Transport::Datagram,
            ),
        ];
        for (source, destination, transport) in cases {
            let encoded = encode_v2_header(source, destination, transport);
            let (parsed, consumed) = parse_v2_header(&encoded).unwrap();
            assert_eq!(consumed, encoded.len(), "{source} -> {destination}");
            assert_eq!(parsed.source, Some(source), "{source}");
            assert_eq!(parsed.destination, Some(destination), "{destination}");
            assert_eq!(parsed.transport, Some(transport), "{source}");
        }
    }

    #[test]
    fn encodes_ipv4_header_bytes() {
        let encoded = encode_v2_header(
            socket("192.0.2.1:56324"),
            socket("198.51.100.7:443"),
            Transport::Stream,
        );
        let want: [u8; 28] = [
            0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11,
            0x00, 0x0C, 192, 0, 2, 1, 198, 51, 100, 7, 0xDC, 0x04, 0x01, 0xBB,
        ];
        assert_eq!(encoded, want);
    }

    #[test]
    fn payload_after_header_is_left_alone() {
        let mut wire = encode_v2_header(
            socket("192.0.2.1:1"),
            socket("192.0.2.2:2"),
            Transport::Stream,
        );
        wire.extend_from_slice(b"hello");
        let (parsed, consumed) = parse_v2_header(&wire).unwrap();
        assert_eq!(parsed.source, Some(socket("192.0.2.1:1")));
        assert_eq!(&wire[consumed..], b"hello");
    }

    #[test]
    fn mixed_families_encode_as_ipv6() {
        let encoded = encode_v2_header(
            socket("192.0.2.1:1234"),
            socket("[2001:db8::2]:443"),
            Transport::Stream,
        );
        assert_eq!(encoded[13], 0x21);
        let (parsed, _) = parse_v2_header(&encoded).unwrap();
        assert_eq!(parsed.source, Some(socket("[::ffff:192.0.2.1]:1234")));
        assert_eq!(parsed.destination, Some(socket("[2001:db8::2]:443")));
    }

    #[test]
    fn local_command_uses_real_endpoints() {
        let body = address_block(
            socket("192.0.2.1:1"),
            socket("192.0.2.2:2"),
            Transport::Stream,
        );
        let wire = raw_header(0x20, 0x11, &body);
        let (parsed, consumed) = parse_v2_header(&wire).unwrap();
        assert_eq!(parsed, ParsedHeader::default());
        assert_eq!(consumed, wire.len());
    }

    #[test]
    fn unspecified_and_unix_use_real_endpoints() {
        // Unspecified family: the body is TLV vectors only (one NOOP).
        let cases: [(u8, Vec<u8>); 2] = [
            (0x00, vec![0x04, 0x00, 0x01, b'x']),
            (0x31, vec![0u8; ADDRESS_LEN_UNIX]),
        ];
        for (family_byte, body) in cases {
            let wire = raw_header(0x21, family_byte, &body);
            let (parsed, consumed) = parse_v2_header(&wire).unwrap();
            assert_eq!(parsed, ParsedHeader::default(), "{family_byte:#04x}");
            assert_eq!(consumed, wire.len(), "{family_byte:#04x}");
        }
    }

    #[test]
    fn unknown_tlv_is_skipped() {
        let mut wire = encode_v2_header(
            socket("192.0.2.1:1"),
            socket("192.0.2.2:2"),
            Transport::Stream,
        );
        // NOOP with three bytes, then an unknown type with two bytes.
        wire = with_tlv(wire, &[0x04, 0x00, 0x03, b'a', b'b', b'c']);
        wire = with_tlv(wire, &[0x99, 0x00, 0x02, b'x', b'y']);
        let (parsed, consumed) = parse_v2_header(&wire).unwrap();
        assert_eq!(parsed.source, Some(socket("192.0.2.1:1")));
        assert_eq!(consumed, wire.len());
    }

    #[test]
    fn crc32c_tlv_is_verified() {
        let base = encode_v2_header(
            socket("192.0.2.1:1"),
            socket("192.0.2.2:2"),
            Transport::Stream,
        );
        let mut wire = with_tlv(base, &[TLV_CRC32C, 0x00, 0x04, 0, 0, 0, 0]);
        let checksum = crc32c(&wire);
        let value_at = wire.len() - 4;
        wire[value_at..].copy_from_slice(&checksum.to_be_bytes());
        assert!(parse_v2_header(&wire).is_ok());

        wire[value_at] ^= 0xFF;
        assert_eq!(parse_v2_header(&wire), Err(ProxyError::CrcMismatch));
    }

    #[test]
    fn invalid_headers() {
        let good = encode_v2_header(
            socket("192.0.2.1:1"),
            socket("192.0.2.2:2"),
            Transport::Stream,
        );
        let mut bad_signature = good.clone();
        bad_signature[0] = b'X';
        let mut bad_version = good.clone();
        bad_version[12] = 0x11;
        let mut bad_command = good.clone();
        bad_command[12] = 0x23;
        let mut bad_family = good.clone();
        bad_family[13] = 0x41;
        let mut bad_transport = good.clone();
        bad_transport[13] = 0x13;
        let short_ipv6 = raw_header(
            0x21,
            0x21,
            &address_block(
                socket("192.0.2.1:1"),
                socket("192.0.2.2:2"),
                Transport::Stream,
            ),
        );
        let bad_tlv_len = with_tlv(good.clone(), &[0x04, 0xFF, 0xFF]);

        let cases: [(&[u8], ProxyError); 8] = [
            (&bad_signature, ProxyError::InvalidSignature),
            (&bad_version, ProxyError::UnsupportedVersion(0x11)),
            (&bad_command, ProxyError::UnsupportedCommand(0x23)),
            (&bad_family, ProxyError::InvalidFamily(0x41)),
            (&bad_transport, ProxyError::InvalidTransport(0x13)),
            (&short_ipv6, ProxyError::InvalidLength(12)),
            (&bad_tlv_len, ProxyError::InvalidTlv),
            (&good[..20], ProxyError::Truncated),
        ];
        for (wire, want) in cases {
            assert_eq!(parse_v2_header(wire), Err(want));
        }
        assert_eq!(parse_v2_header(b"short"), Err(ProxyError::Truncated));
    }

    #[tokio::test]
    async fn read_header_from_stream() {
        use tokio::io::AsyncReadExt;

        let mut wire = encode_v2_header(
            socket("192.0.2.1:1"),
            socket("192.0.2.2:2"),
            Transport::Stream,
        );
        wire.extend_from_slice(b"hello");
        let mut reader = std::io::Cursor::new(wire);
        let parsed = read_v2_header(&mut reader, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(parsed.source, Some(socket("192.0.2.1:1")));
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"hello");
    }
}
