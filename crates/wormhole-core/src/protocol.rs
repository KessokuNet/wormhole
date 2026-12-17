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
//! stream and writes the rule index as one decimal line. The client dials
//! that rule's target and copies bytes in both directions.
//!
//! Forwarded UDP traffic uses QUIC datagrams. Each datagram is an 8-byte
//! header followed by one UDP payload:
//!
//! ```text
//! $rule_id: u32 little endian
//! $flow_id: u32 little endian
//! $payload: the UDP datagram bytes
//! ```
//!
//! A flow is one remote source address talking to one publish rule. The
//! relay server allocates flow ids. The same header applies in both
//! directions, so replies carry the flow id of the datagram they answer.

use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// Length of the datagram header (`$rule_id` and `$flow_id`, 4 bytes each).
pub const DATAGRAM_HEADER_LEN: usize = 8;

/// Upper bound for one control or stream-header line. The auth
/// line carries a whole JWT: an ML-DSA-65 signature alone is
/// about 4.4 KB base64, and the claims add more.
pub const MAX_LINE_LEN: usize = 32768;

pub fn encode_datagram(rule_id: u32, flow_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DATAGRAM_HEADER_LEN + payload.len());
    out.extend_from_slice(&rule_id.to_le_bytes());
    out.extend_from_slice(&flow_id.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Split a datagram into `(rule_id, flow_id, payload)`. Returns `None`
/// when the datagram is shorter than the header.
pub fn decode_datagram(data: &[u8]) -> Option<(u32, u32, &[u8])> {
    let header = data.get(..DATAGRAM_HEADER_LEN)?;
    let rule_id = u32::from_le_bytes(header[0..4].try_into().ok()?);
    let flow_id = u32::from_le_bytes(header[4..8].try_into().ok()?);
    Some((rule_id, flow_id, &data[DATAGRAM_HEADER_LEN..]))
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
        let cases: [(u32, u32, &[u8]); 3] = [
            (0, 0, b""),
            (3, 42, b"hello"),
            (u32::MAX, 7, &[0, 1, 2, 255]),
        ];
        for (rule_id, flow_id, payload) in cases {
            let encoded = encode_datagram(rule_id, flow_id, payload);
            assert_eq!(encoded.len(), DATAGRAM_HEADER_LEN + payload.len());
            let (got_rule, got_flow, got_payload) =
                decode_datagram(&encoded).expect("valid datagram");
            assert_eq!((got_rule, got_flow), (rule_id, flow_id));
            assert_eq!(got_payload, payload);
        }
        assert!(decode_datagram(b"short").is_none());
        assert!(decode_datagram(b"").is_none());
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
