//! Publish syntax for forwarded ports, similar to Docker `-p`.
//!
//! A spec names a server listener and a client target. Traffic to the
//! listener goes over the tunnel to the target service on the client.
//!
//! Flat form:
//!
//! ```text
//! [[$listen_ip:]$listen_port:]$target_host:$target_port[/$protocol]
//! ```
//!
//! Bracketed form, with each endpoint in brackets:
//!
//! ```text
//! [$listen_endpoint]:[$target_endpoint][/$protocol]
//! [$listen_endpoint][$target_endpoint][/$protocol]
//! ```
//!
//! Each endpoint is `[$host:]$port`. The colon between bracketed
//! endpoints is optional. Do not mix the two forms in one spec.
//!
//! Examples:
//!
//! - `8080:127.0.0.1:80`: server `0.0.0.0:8080` -> client `127.0.0.1:80`
//! - `[127.0.0.1:8080]:[127.0.0.1:80]`: same, with both sides in brackets
//! - `127.0.0.1:8080:127.0.0.1:80`: server listens on loopback only
//! - `8080:80`: target host defaults to `127.0.0.1`
//! - `[8080]:[80]`: bracketed form of the above
//! - `127.0.0.1:8080:80`: target host defaults to `127.0.0.1`
//! - `[::1]:8080:[::1]:80/udp`: IPv6 listener and target over UDP
//!
//! The listen port is always required. The server must not pick a random
//! port, because external clients need to know where to connect.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

use thiserror::Error;

pub const DEFAULT_LISTEN_IP: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
pub const DEFAULT_TARGET_HOST: &str = "127.0.0.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        })
    }
}

#[derive(Debug, Error)]
pub enum PublishError {
    #[error(
        "invalid publish spec: expected [[$listen_ip:]$listen_port:]$target_host:$target_port[/tcp|udp] or [$listen_endpoint]:[$target_endpoint][/tcp|udp]"
    )]
    InvalidSpec,

    #[error("invalid port `{0}` in publish spec (expected 1-65535)")]
    InvalidPort(String),

    #[error("invalid listen IP `{0}` in publish spec")]
    InvalidListenIp(String),

    #[error("invalid target host `{0}` in publish spec")]
    InvalidTargetHost(String),

    #[error("unsupported protocol `{0}` in publish spec (expected tcp or udp)")]
    UnsupportedProtocol(String),

    #[error("Port `{0}` is already published by another client service")]
    PortAlreadyPublished(u16),
}

/// One forwarded port: a server-side listener (`listen`) whose traffic is
/// forwarded to a local service on the client (`target_host`:`target_port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publish {
    /// Address the server should listen on for forwarded traffic.
    pub listen: SocketAddr,
    /// Host of the local service on the client. May be a hostname; it is
    /// resolved when a forwarded connection is made.
    pub target_host: String,
    /// Port of the local service on the client.
    pub target_port: u16,
    pub protocol: Protocol,
}

impl Publish {
    /// The target as a `(&str, u16)` pair, suitable for `TcpStream::connect`
    /// and similar APIs that perform resolution.
    pub fn target(&self) -> (&str, u16) {
        (&self.target_host, self.target_port)
    }

    /// The target as a concrete socket address, if `target_host` is an IP.
    pub fn target_socket_addr(&self) -> Option<SocketAddr> {
        self.target_host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.target_port))
    }
}

impl fmt::Display for Publish {
    /// Canonical bracket-grouped form: `[listen]:[target]/protocol`
    /// (with the listen IP always explicit).
    /// Parsing this output always yields an equal value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SocketAddr's Display brackets IPv6 listen addresses, producing
        // a nested `[[::1]:8080]` group; the parser handles that.
        // Bracket an IPv6 target host the same way.
        let target_host = if self.target_host.contains(':') {
            format!("[{}]", self.target_host)
        } else {
            self.target_host.clone()
        };
        write!(
            f,
            "[{}]:[{}:{}]/{}",
            self.listen, target_host, self.target_port, self.protocol
        )
    }
}

impl FromStr for Publish {
    type Err = PublishError;

    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        let (spec, protocol) = match spec.rsplit_once('/') {
            Some((rest, proto)) => {
                let protocol = match proto.to_ascii_lowercase().as_str() {
                    "tcp" => Protocol::Tcp,
                    "udp" => Protocol::Udp,
                    _ => return Err(PublishError::UnsupportedProtocol(proto.to_owned())),
                };
                (rest, protocol)
            }
            None => (spec, Protocol::default()),
        };

        // Bracket-grouped form: `[listen]:[target]` or `[listen][target]`.
        if let Some(result) = parse_bracketed_pair(spec, protocol) {
            return result;
        }

        let parts = split_outside_brackets(spec);

        // Reject empty tokens (e.g. `8080::80`, leading/trailing colons).
        if parts.iter().any(|p| p.is_empty()) {
            return Err(PublishError::InvalidSpec);
        }

        let (listen_ip, listen_port, target_host, target_port) = match parts.as_slice() {
            // `listenPort:targetPort`
            [listen_port, target_port] => (
                DEFAULT_LISTEN_IP,
                parse_port(listen_port)?,
                DEFAULT_TARGET_HOST.to_owned(),
                parse_port(target_port)?,
            ),
            // `listenPort:targetHost:targetPort`
            [listen_port, target_host, target_port]
                if is_port_token(listen_port) && is_port_token(target_port) =>
            {
                (
                    DEFAULT_LISTEN_IP,
                    parse_port(listen_port)?,
                    validate_target_host(target_host)?,
                    parse_port(target_port)?,
                )
            }
            // `listenIP:listenPort:targetPort`
            [listen_ip, listen_port, target_port] => (
                parse_listen_ip(listen_ip)?,
                parse_port(listen_port)?,
                DEFAULT_TARGET_HOST.to_owned(),
                parse_port(target_port)?,
            ),
            // `listenIP:listenPort:targetHost:targetPort`
            [listen_ip, listen_port, target_host, target_port] => (
                parse_listen_ip(listen_ip)?,
                parse_port(listen_port)?,
                validate_target_host(target_host)?,
                parse_port(target_port)?,
            ),
            _ => return Err(PublishError::InvalidSpec),
        };

        Ok(Publish {
            listen: SocketAddr::new(listen_ip, listen_port),
            target_host,
            target_port,
            protocol,
        })
    }
}

/// Split on `:` but not inside `[...]` (IPv6 literals, and bracketed
/// endpoint groups, which may nest an IPv6 literal).
fn split_outside_brackets(spec: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth: usize = 0;
    for ch in spec.chars() {
        match ch {
            '[' => {
                depth += 1;
                current.push(ch);
            }
            ']' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ':' if depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    parts.push(current);
    parts
}

/// Byte index of the `]` matching the `[` at `start`, if balanced.
fn matching_bracket(s: &str, start: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, ch) in s[start..].char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(start + i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Try to parse the bracket-grouped form `[listen]:[target]` or
/// `[listen][target]`. Returns `None` when the spec is not in this form
/// (including flat forms whose first token is a bracketed IPv6 literal),
/// so the caller can fall through to flat parsing.
fn parse_bracketed_pair(spec: &str, protocol: Protocol) -> Option<Result<Publish, PublishError>> {
    if !spec.starts_with('[') {
        return None;
    }
    let first_end = matching_bracket(spec, 0)?;
    let listen_group = &spec[..=first_end];
    let rest = &spec[first_end + 1..];
    // The separator between the groups is an optional single colon.
    let target_group = rest.strip_prefix(':').unwrap_or(rest);
    let target_end = matching_bracket(target_group, 0)?;
    if target_end != target_group.len() - 1 {
        return None; // trailing junk: not the bracketed form
    }
    Some((|| {
        let (listen_ip, listen_port) = parse_endpoint(listen_group, true)?;
        let listen_ip: IpAddr = listen_ip
            .parse()
            .map_err(|_| PublishError::InvalidListenIp(listen_ip.clone()))?;
        let (target_host, target_port) = parse_endpoint(target_group, false)?;
        Ok(Publish {
            listen: SocketAddr::new(listen_ip, listen_port),
            target_host,
            target_port,
            protocol,
        })
    })())
}

/// Parse one bracketed endpoint group (`[port]` or `[host:port]`) into
/// its host (as a string) and port. For the listen side the host must be
/// an IP literal and defaults to `DEFAULT_LISTEN_IP`; for the target side
/// it may be a hostname and defaults to `DEFAULT_TARGET_HOST`.
fn parse_endpoint(group: &str, is_listen: bool) -> Result<(String, u16), PublishError> {
    let inner = group
        .strip_prefix('[')
        .and_then(|g| g.strip_suffix(']'))
        .ok_or(PublishError::InvalidSpec)?;
    if inner.is_empty() {
        return Err(PublishError::InvalidSpec);
    }

    let (host, port_token): (Option<String>, &str) = if inner.starts_with('[') {
        // Bracketed host literal: `[::1]:8080` inside the group.
        let close = matching_bracket(inner, 0).ok_or(PublishError::InvalidSpec)?;
        let host = &inner[1..close];
        let after = &inner[close + 1..];
        let port_token = after.strip_prefix(':').ok_or(PublishError::InvalidSpec)?;
        (Some(host.to_owned()), port_token)
    } else if let Some((host, port)) = inner.rsplit_once(':') {
        // `host:port`: splitting at the *last* colon also handles a bare
        // IPv6 host (`[::1:8080]` inside the group).
        (Some(host.to_owned()), port)
    } else {
        // Bare port: host takes the side's default.
        (None, inner)
    };

    let port = parse_port(port_token)?;
    let host = match host {
        Some(host) if is_listen => {
            // Validate now; the caller re-parses. Keeps error kinds right.
            parse_listen_ip(&host)?;
            host
        }
        Some(host) => validate_target_host(&host)?,
        None => {
            if is_listen {
                DEFAULT_LISTEN_IP.to_string()
            } else {
                DEFAULT_TARGET_HOST.to_owned()
            }
        }
    };
    Ok((host, port))
}

fn strip_brackets(token: &str) -> &str {
    token
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or(token)
}

fn is_port_token(token: &str) -> bool {
    token.parse::<u16>().is_ok()
}

fn parse_port(token: &str) -> Result<u16, PublishError> {
    match token.parse::<u16>() {
        Ok(0) | Err(_) => Err(PublishError::InvalidPort(token.to_owned())),
        Ok(port) => Ok(port),
    }
}

fn parse_listen_ip(token: &str) -> Result<IpAddr, PublishError> {
    strip_brackets(token)
        .parse::<IpAddr>()
        .map_err(|_| PublishError::InvalidListenIp(token.to_owned()))
}

fn validate_target_host(token: &str) -> Result<String, PublishError> {
    let host = strip_brackets(token);
    if host.is_empty() || host.chars().any(|c| c.is_whitespace()) {
        return Err(PublishError::InvalidTargetHost(token.to_owned()));
    }
    Ok(host.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected(listen: &str, host: &str, port: u16, protocol: Protocol) -> Publish {
        Publish {
            listen: listen.parse().unwrap(),
            target_host: host.to_owned(),
            target_port: port,
            protocol,
        }
    }

    #[test]
    fn valid() {
        use Protocol::*;
        let cases = [
            (
                "8080:127.0.0.1:80",
                expected("0.0.0.0:8080", "127.0.0.1", 80, Tcp),
            ),
            (
                "127.0.0.1:8080:127.0.0.1:80",
                expected("127.0.0.1:8080", "127.0.0.1", 80, Tcp),
            ),
            ("8080:80", expected("0.0.0.0:8080", "127.0.0.1", 80, Tcp)),
            (
                "127.0.0.1:8080:80",
                expected("127.0.0.1:8080", "127.0.0.1", 80, Tcp),
            ),
            (
                "8080:localhost:3000",
                expected("0.0.0.0:8080", "localhost", 3000, Tcp),
            ),
            (
                "5353:127.0.0.1:53/udp",
                expected("0.0.0.0:5353", "127.0.0.1", 53, Udp),
            ),
            (
                "[::1]:8080:[::1]:80/udp",
                expected("[::1]:8080", "::1", 80, Udp),
            ),
            (
                "[127.0.0.1:8080]:[127.0.0.1:80]",
                expected("127.0.0.1:8080", "127.0.0.1", 80, Tcp),
            ),
            (
                "[127.0.0.1:8080][127.0.0.1:80]",
                expected("127.0.0.1:8080", "127.0.0.1", 80, Tcp),
            ),
            (
                "[8080]:[80]",
                expected("0.0.0.0:8080", "127.0.0.1", 80, Tcp),
            ),
            (
                "[8080]:[localhost:3000]",
                expected("0.0.0.0:8080", "localhost", 3000, Tcp),
            ),
            (
                "[[::1]:8080]:[[::1]:80]/udp",
                expected("[::1]:8080", "::1", 80, Udp),
            ),
            (
                "[::1:8080]:[::1:80]",
                expected("[::1]:8080", "::1", 80, Tcp),
            ),
        ];
        for (spec, want) in cases {
            let got: Publish = spec.parse().unwrap();
            assert_eq!(got, want, "{spec}");
            assert_eq!(
                got.to_string().parse::<Publish>().unwrap(),
                want,
                "{spec} display"
            );
        }
    }

    #[test]
    fn invalid() {
        for spec in [
            "",
            "8080",
            "0:80",
            "8080:0",
            "99999:80",
            "8080:127.0.0.1",
            "8080:127.0.0.1:80/sctp",
            "8080:80/",
            "8080::80",
            ":8080:80",
            "8080:80:",
            "a:b:c:d:e",
            "localhost:8080:127.0.0.1:80",
            "[localhost:8080]:[127.0.0.1:80]",
            "[8080]:[80]:[90]",
            "[8080]:[]",
            "[8080]:[127.0.0.1:80",
            "[8080]:80",
            "8080:[127.0.0.1:80]",
        ] {
            assert!(spec.parse::<Publish>().is_err(), "{spec}");
        }
    }
}
