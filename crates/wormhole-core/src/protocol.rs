//! Wire format for the client control stream, TCP streams, and UDP
//! datagrams.
//!
//! The first bidirectional stream a client opens is the control stream.
//! The client writes one auth line first (`auth $token`, or `auth none`
//! when it has no token), then one publish rule per line (the canonical
//! bracket-grouped form from [`crate::publish`]), and half-closes its
//! send side. The relay server replies with one result line per rule, in
//! the same order, then half-closes its send side. When the token is
//! rejected the server instead replies `err auth $message` and closes
//! the connection.
//!
//! For a forwarded TCP connection the relay server opens a bidirectional
//! stream and writes one header line: the rule index, the source socket
//! address, and the destination socket address the relay server accepted
//! the connection on, separated by spaces. The client dials that rule's
//! target and copies bytes in both directions. A header line with only
//! the rule index is also accepted, for a peer that sends no endpoints.
//!
//! Forwarded UDP traffic uses QUIC datagrams. Each datagram is a header
//! followed by one UDP payload:
//!
//! ```text
//! $flags: u8 (bit 0: an endpoint block follows the ids)
//! $rule_id: u32 little endian
//! $flow_id: u32 little endian
//! $peer: source and destination socket addresses in a PROXY v2
//!        address block, present only when bit 0 of $flags is set
//! $payload: the UDP datagram bytes
//! ```
//!
//! A flow is one remote source address talking to one publish rule. The
//! relay server allocates flow ids. The same header applies in both
//! directions, so replies carry the flow id of the datagram they answer.
//! Datagrams from the relay server carry the endpoint block on every
//! datagram, so the client learns the endpoints even if an earlier
//! datagram of the flow was lost.

use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// Length of a datagram header without the endpoint block (one flags
/// byte, then `$rule_id` and `$flow_id`, 4 bytes each).
pub const DATAGRAM_HEADER_LEN: usize = 9;

/// Flag bit marking a PROXY v2 address block after the datagram ids.
const DATAGRAM_FLAG_PEER: u8 = 0x01;

/// Upper bound for one control or stream-header line. The auth
/// line carries a whole JWT: an ML-DSA-65 signature alone is
/// about 4.4 KB base64, and the claims add more.
pub const MAX_LINE_LEN: usize = 32768;

pub fn encode_datagram(
    rule_id: u32,
    flow_id: u32,
    peer: Option<(SocketAddr, SocketAddr)>,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(DATAGRAM_HEADER_LEN + payload.len());
    out.push(if peer.is_some() {
        DATAGRAM_FLAG_PEER
    } else {
        0
    });
    out.extend_from_slice(&rule_id.to_le_bytes());
    out.extend_from_slice(&flow_id.to_le_bytes());
    if let Some((source, destination)) = peer {
        out.extend_from_slice(&crate::proxy_protocol::encode_address_block(
            source,
            destination,
            crate::proxy_protocol::Transport::Datagram,
        ));
    }
    out.extend_from_slice(payload);
    out
}

/// One decoded tunnel datagram. `peer` holds the source and
/// destination endpoints when the datagram carries an endpoint block.
pub struct DecodedDatagram<'a> {
    pub rule_id: u32,
    pub flow_id: u32,
    pub peer: Option<(SocketAddr, SocketAddr)>,
    pub payload: &'a [u8],
}

/// Split a datagram into its header fields and payload. Returns
/// `None` when the datagram is shorter than the header or the
/// endpoint block is invalid.
pub fn decode_datagram(data: &[u8]) -> Option<DecodedDatagram<'_>> {
    let header = data.get(..DATAGRAM_HEADER_LEN)?;
    let flags = header[0];
    if flags & !DATAGRAM_FLAG_PEER != 0 {
        return None;
    }
    let rule_id = u32::from_le_bytes(header[1..5].try_into().ok()?);
    let flow_id = u32::from_le_bytes(header[5..9].try_into().ok()?);
    let (peer, offset) = if flags & DATAGRAM_FLAG_PEER != 0 {
        let (source, destination, _, consumed) =
            crate::proxy_protocol::decode_address_block(&data[DATAGRAM_HEADER_LEN..])?;
        (Some((source, destination)), DATAGRAM_HEADER_LEN + consumed)
    } else {
        (None, DATAGRAM_HEADER_LEN)
    };
    Some(DecodedDatagram {
        rule_id,
        flow_id,
        peer,
        payload: &data[offset..],
    })
}

/// Format the header line that opens a forwarded TCP stream:
/// `$rule_id $source $destination`. The trailing newline is not
/// included. Socket address text contains no spaces, so the three
/// fields split cleanly on whitespace.
pub fn encode_stream_header(rule_id: u32, source: SocketAddr, destination: SocketAddr) -> String {
    format!("{rule_id} {source} {destination}")
}

/// Parse one forwarded-stream header line. Returns the rule index and
/// the endpoints when present. A line with only the rule index yields
/// `None` endpoints.
pub fn parse_stream_header(line: &str) -> Option<(u32, Option<(SocketAddr, SocketAddr)>)> {
    let mut fields = line.split_whitespace();
    let rule_id: u32 = fields.next()?.parse().ok()?;
    let peer = match (fields.next(), fields.next()) {
        (None, None) => None,
        (Some(source), Some(destination)) => {
            Some((source.parse().ok()?, destination.parse().ok()?))
        }
        _ => return None,
    };
    if fields.next().is_some() {
        return None;
    }
    Some((rule_id, peer))
}

/// Format the auth line that opens the control stream: `auth $token`,
/// or `auth none` when the client has no token.
pub fn encode_auth_line(token: Option<&str>) -> String {
    match token {
        Some(token) => format!("auth {token}"),
        None => "auth none".to_owned(),
    }
}

/// Parse the auth line that opens the control stream. Returns
/// `Some(None)` for `auth none`, `Some(Some(token))` for `auth $token`,
/// and `None` for a line that is not an auth line at all.
pub fn parse_auth_line(line: &str) -> Option<Option<&str>> {
    let token = line.strip_prefix("auth ")?;
    if token == "none" {
        Some(None)
    } else if token.is_empty() || token.contains(char::is_whitespace) {
        None
    } else {
        Some(Some(token))
    }
}

/// Format one bind result line for the control stream: `ok $index` or
/// `err $index $message`. The trailing newline is not included.
pub fn encode_bind_result(index: usize, result: &Result<(), String>) -> String {
    match result {
        Ok(()) => format!("ok {index}"),
        Err(message) => {
            // Result messages stay on one line; whitespace from the
            // underlying error is collapsed so framing cannot break.
            let message = message.split_whitespace().collect::<Vec<_>>().join(" ");
            format!("err {index} {message}")
        }
    }
}

/// Parse one bind result line from the control stream.
pub fn parse_bind_result(line: &str) -> Option<(usize, Result<(), String>)> {
    let mut parts = line.splitn(3, ' ');
    match parts.next()? {
        "ok" => parts.next()?.parse().ok().map(|index| (index, Ok(()))),
        "err" => {
            let index = parts.next()?.parse().ok()?;
            let message = parts.next().unwrap_or_default().to_owned();
            Some((index, Err(message)))
        }
        _ => None,
    }
}

/// Read one newline-terminated line. Returns an empty string at end of
/// stream, which callers treat as the end of a line-framed sequence.
///
/// The reader must be buffered (`tokio::io::BufReader`): bytes past
/// the newline stay in its buffer for the next call.
pub async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<String> {
    let mut line = Vec::new();
    loop {
        // Copy out of the fill buffer first so `consume` can take `&mut`
        // the reader, and check the length as we go so a peer that never
        // sends a newline cannot grow `line` without bound.
        let (consume, found_newline) = {
            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                break;
            }
            match buf.iter().position(|byte| *byte == b'\n') {
                Some(pos) => {
                    line.extend_from_slice(&buf[..pos]);
                    (pos + 1, true)
                }
                None => {
                    line.extend_from_slice(buf);
                    (buf.len(), false)
                }
            }
        };
        reader.consume(consume);
        if line.len() > MAX_LINE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "line exceeds maximum length",
            ));
        }
        if found_newline {
            break;
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    // Control lines are our own ASCII framing, so lossy decoding is safe
    // here: undecodable bytes become replacement characters and the line
    // then fails to parse as a rule or a result.
    Ok(String::from_utf8_lossy(&line).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_round_trip() {
        use std::net::SocketAddr;

        let peer_v4: SocketAddr = "192.0.2.1:56324".parse().unwrap();
        let peer_v4_dst: SocketAddr = "198.51.100.7:53".parse().unwrap();
        let peer_v6: SocketAddr = "[2001:db8::1]:56324".parse().unwrap();
        let peer_v6_dst: SocketAddr = "[2001:db8::2]:53".parse().unwrap();
        type Peer = Option<(SocketAddr, SocketAddr)>;
        let cases: [(u32, u32, Peer, &[u8]); 5] = [
            (0, 0, None, b""),
            (3, 42, None, b"hello"),
            (u32::MAX, 7, None, &[0, 1, 2, 255]),
            (1, 2, Some((peer_v4, peer_v4_dst)), b"hello"),
            (1, 2, Some((peer_v6, peer_v6_dst)), b"hello"),
        ];
        for (rule_id, flow_id, peer, payload) in cases {
            let encoded = encode_datagram(rule_id, flow_id, peer, payload);
            let decoded = decode_datagram(&encoded).expect("valid datagram");
            assert_eq!((decoded.rule_id, decoded.flow_id), (rule_id, flow_id));
            assert_eq!(decoded.peer, peer);
            assert_eq!(decoded.payload, payload);
        }
        assert!(decode_datagram(b"short").is_none());
        assert!(decode_datagram(b"").is_none());
        // Unknown flag bits and a truncated endpoint block are invalid.
        let mut bad_flags = encode_datagram(0, 0, None, b"x");
        bad_flags[0] = 0x02;
        assert!(decode_datagram(&bad_flags).is_none());
        let mut truncated = encode_datagram(0, 0, Some((peer_v4, peer_v4_dst)), b"x");
        truncated.truncate(DATAGRAM_HEADER_LEN + 2);
        assert!(decode_datagram(&truncated).is_none());
    }

    #[test]
    fn stream_header_round_trip() {
        use std::net::SocketAddr;

        let cases = [
            ("192.0.2.1:56324", "198.51.100.7:8080"),
            ("[2001:db8::1]:56324", "[2001:db8::2]:8080"),
        ];
        for (source, destination) in cases {
            let source: SocketAddr = source.parse().unwrap();
            let destination: SocketAddr = destination.parse().unwrap();
            let line = encode_stream_header(3, source, destination);
            assert_eq!(
                parse_stream_header(&line),
                Some((3, Some((source, destination))))
            );
        }
        // A header with only the rule index carries no endpoints.
        assert_eq!(parse_stream_header("3"), Some((3, None)));
        for line in ["", "x", "3 192.0.2.1:1", "3 a b", "3 a b c"] {
            assert!(parse_stream_header(line).is_none(), "{line}");
        }
    }

    #[test]
    fn bind_result_round_trip() {
        let cases: [(usize, Result<(), String>); 3] = [
            (0, Ok(())),
            (2, Ok(())),
            (1, Err("address already in use".to_owned())),
        ];
        for (index, result) in &cases {
            let line = encode_bind_result(*index, result);
            let (got_index, got_result) = parse_bind_result(&line).expect("valid result");
            assert_eq!(got_index, *index);
            assert_eq!(&got_result, result);
            assert!(!line.contains('\n'), "{line}");
        }
        // Multi-line error text collapses to one line on encode.
        let line = encode_bind_result(0, &Err("first\nsecond".to_owned()));
        assert_eq!(
            parse_bind_result(&line).unwrap().1,
            Err("first second".to_owned())
        );
        assert!(parse_bind_result("bogus 0").is_none());
        assert!(parse_bind_result("ok nope").is_none());
    }

    #[test]
    fn auth_line_round_trip() {
        assert_eq!(parse_auth_line(&encode_auth_line(None)), Some(None));
        assert_eq!(
            parse_auth_line(&encode_auth_line(Some("abc.def.ghi"))),
            Some(Some("abc.def.ghi"))
        );
        assert_eq!(parse_auth_line("8080:80"), None);
        assert_eq!(parse_auth_line("auth "), None);
        assert_eq!(parse_auth_line("auth two words"), None);
    }
}
