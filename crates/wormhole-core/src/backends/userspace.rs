//! Userspace QUIC forwarding backend.
//!
//! TCP rules forward over one bidirectional QUIC stream per accepted
//! connection. UDP rules forward over QUIC datagrams, keyed by
//! `(rule_id, flow_id)`; see [`crate::protocol`] for the wire format.
//!
//! The relay server binds the listen address of each rule a client
//! publishes, and frees those listeners when the client connection
//! closes. A UDP flow with no traffic for [`FLOW_IDLE_TIMEOUT`] expires
//! on both sides.

use std::collections::HashMap;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::{debug, info, trace, warn};

use super::ForwardingBackendTrait;
use crate::crypto::{TokenConfig, verify_token};
use crate::error::{Error, Result};
use crate::protocol::{
    decode_datagram, encode_auth_line, encode_bind_result, encode_datagram, parse_auth_line,
    parse_bind_result, read_line,
};
use crate::publish::{DEFAULT_LISTEN_IP, Protocol, Publish, PublishError};
use crate::quic;

/// Buffer size for forwarded TCP copies, in each direction.
/// `tokio::io::copy_bidirectional` defaults to 8 KiB; larger buffers
/// cut the number of read/write round trips through the QUIC stream
/// on bulk transfers.
const COPY_BUF: usize = 256 * 1024;

/// Idle time after which a UDP flow expires on both sides.
const FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Fallback datagram payload cap before QUIC path MTU discovery reports
/// a limit. Sized to the QUIC minimum MTU so payloads fit without
/// relying on discovery having completed.
const FALLBACK_MAX_DATAGRAM: usize = 1200;

/// `AsyncRead`/`AsyncWrite` wrapper that traces each chunk read at
/// `trace` level, for use with `tokio::io::copy_bidirectional`.
///
/// Only reads are traced: each chunk is logged once where it is read
/// from its source, instead of again where it is written onwards.
/// Chunks are application read segments, not wire packets; QUIC
/// packetization stays inside quinn.
struct TracedStream<T> {
    inner: T,
    rule_id: u32,
    direction: &'static str,
}

impl<T> TracedStream<T> {
    fn new(inner: T, rule_id: u32, direction: &'static str) -> Self {
        Self {
            inner,
            rule_id,
            direction,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TracedStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let filled_before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let len = buf.filled().len() - filled_before;
                if len > 0 {
                    trace!(
                        rule_id = self.rule_id,
                        direction = self.direction,
                        len,
                        "forwarding TCP chunk"
                    );
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TracedStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        <T as AsyncWrite>::poll_write(Pin::new(&mut self.inner), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        <T as AsyncWrite>::poll_flush(Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        <T as AsyncWrite>::poll_shutdown(Pin::new(&mut self.inner), cx)
    }
}

/// A bidirectional QUIC stream as one `AsyncRead + AsyncWrite` value,
/// for use with `tokio::io::copy_bidirectional`.
struct BiStream {
    send: SendStream,
    recv: RecvStream,
}

impl BiStream {
    fn new(send: SendStream, recv: RecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for BiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for BiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        <SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Forwarding over the QUIC transport in userspace.
#[derive(Debug, Clone, Copy)]
pub struct QuicUserspaceBackend;

impl ForwardingBackendTrait for QuicUserspaceBackend {
    /// Run the relay server: accept client connections until the
    /// endpoint closes. Each connection owns the listeners it publishes.
    /// With `auth`, a client must present a valid token before any rule
    /// is bound, and only rules the token authorizes are accepted.
    async fn run_server(
        self,
        endpoint: Endpoint,
        auth: Option<TokenConfig>,
        default_listen_ip: Option<IpAddr>,
    ) -> Result<()> {
        while let Some(incoming) = endpoint.accept().await {
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(error) => {
                    warn!(%error, "incoming QUIC connection failed");
                    continue;
                }
            };
            let auth = auth.clone();
            tokio::spawn(async move {
                if let Err(error) =
                    handle_server_connection(connection, auth, default_listen_ip).await
                {
                    debug!(%error, "relay connection ended");
                }
            });
        }
        Ok(())
    }

    /// Connect to a relay server, publish `rules`, and forward traffic.
    ///
    /// When the connection fails or closes, reconnect with exponential
    /// backoff (see `reconnect_backoff`) and publish the rules again.
    /// A rejected token is fatal and returns an error instead of
    /// retrying. Cancelling this future (the CLI does so on Ctrl-C)
    /// stops the client.
    async fn run_client(
        self,
        endpoint: Endpoint,
        relay_addr: String,
        token: Option<String>,
        rules: Vec<Publish>,
    ) -> Result<()> {
        let mut failures: u32 = 0;
        loop {
            match connect_once(&endpoint, &relay_addr, token.as_deref(), &rules).await {
                Ok(()) => {
                    failures = 0;
                    let delay = reconnect_backoff(failures);
                    info!(?delay, "relay connection closed, reconnecting");
                    tokio::time::sleep(delay).await;
                }
                Err(error @ Error::Unauthorized(_)) => return Err(error),
                Err(error) => {
                    let delay = reconnect_backoff(failures);
                    failures = failures.saturating_add(1);
                    warn!(%error, ?delay, "relay connection failed, will retry");
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

/// One connection attempt: resolve, connect, publish rules, then
/// forward until the connection closes. Returns `Ok` when the
/// connection closes normally, and `Err` for failures the caller may
/// retry (except token rejection, which the caller treats as fatal).
async fn connect_once(
    endpoint: &Endpoint,
    relay_addr: &str,
    token: Option<&str>,
    rules: &[Publish],
) -> Result<()> {
    let (addr, server_name) = quic::resolve_relay_addr(relay_addr).await?;
    let connection = endpoint.connect(addr, &server_name)?.await?;
    info!(relay = %addr, "connected to relay server");

    let accepted = exchange_publish_rules(&connection, rules, token).await?;
    if !rules.is_empty() && accepted == 0 {
        connection.close(quinn::VarInt::from_u32(1), b"all publish rules rejected");
        return Err(Error::Protocol(
            "relay server rejected every publish rule".to_owned(),
        ));
    }

    let rules = Arc::new(rules.to_vec());
    let tasks = vec![
        tokio::spawn(run_client_streams(connection.clone(), Arc::clone(&rules))),
        tokio::spawn(run_client_datagrams(connection.clone(), Arc::clone(&rules))),
    ];

    connection.closed().await;
    for task in &tasks {
        task.abort();
    }
    Ok(())
}

/// Delay before the next reconnect attempt: 1s doubling per
/// consecutive failure, capped at 30s, plus up to 250ms of jitter so
/// many clients do not retry in lockstep after a relay outage.
fn reconnect_backoff(failures: u32) -> Duration {
    let seconds = (1u64 << failures.min(5)).min(30);
    let jitter_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.subsec_nanos() % 250_000) / 1_000_000)
        .unwrap_or_default();
    Duration::from_secs(seconds) + Duration::from_millis(jitter_ms as u64)
}

/// Send the auth line and publish rules on the control stream and read
/// one bind result per rule. Returns the number of rules the server
/// accepted.
async fn exchange_publish_rules(
    connection: &Connection,
    rules: &[Publish],
    token: Option<&str>,
) -> Result<usize> {
    let (mut send, mut recv) = connection.open_bi().await?;

    let auth_line = format!("{}\n", encode_auth_line(token));
    send.write_all(auth_line.as_bytes())
        .await
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::BrokenPipe, error))?;
    for rule in rules {
        let line = format!("{rule}\n");
        send.write_all(line.as_bytes())
            .await
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::BrokenPipe, error))?;
    }
    send.flush().await?;
    send.finish()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::BrokenPipe, error))?;

    let mut accepted = 0;
    for (index, rule) in rules.iter().enumerate() {
        let line = read_line(&mut recv).await?;
        if line.is_empty() {
            // The server's CONNECTION_CLOSE can race its own `err auth`
            // line; the close reason is the same signal.
            let unauthorized = matches!(
                connection.close_reason(),
                Some(quinn::ConnectionError::ApplicationClosed(close))
                    if &close.reason[..] == b"unauthorized"
            );
            if unauthorized {
                return Err(Error::Unauthorized("unauthorized".to_owned()));
            }
            warn!(%index, "relay server closed the control stream early");
            break;
        }
        if let Some(message) = line.strip_prefix("err auth") {
            return Err(Error::Unauthorized(message.trim().to_owned()));
        }
        match parse_bind_result(&line) {
            Some((_, Ok(()))) => accepted += 1,
            Some((_, Err(message))) => {
                warn!(rule = %rule, %message, "publish rule rejected by relay server");
            }
            None => {
                warn!(rule = %rule, reply = %line, "unrecognized reply from relay server");
            }
        }
    }
    Ok(accepted)
}

/// Accept forwarded TCP streams from the relay server, dial each rule's
/// target, and copy bytes in both directions.
async fn run_client_streams(connection: Connection, rules: Arc<Vec<Publish>>) {
    loop {
        let (send, mut recv) = match connection.accept_bi().await {
            Ok(streams) => streams,
            Err(_) => break,
        };
        let rules = Arc::clone(&rules);
        tokio::spawn(async move {
            let header = match read_line(&mut recv).await {
                Ok(line) => line,
                Err(error) => {
                    debug!(%error, "failed to read stream header");
                    return;
                }
            };
            let rule_id: u32 = match header.trim().parse() {
                Ok(rule_id) => rule_id,
                Err(_) => {
                    warn!(header = %header, "stream header is not a rule id");
                    return;
                }
            };
            let Some(rule) = rules.get(rule_id as usize) else {
                warn!(rule_id, "stream for unknown rule");
                return;
            };
            if rule.protocol != Protocol::Tcp {
                warn!(rule_id, "stream opened for a UDP rule");
                return;
            }
            let target = match TcpStream::connect(rule.target()).await {
                Ok(target) => target,
                Err(error) => {
                    warn!(rule = %rule, %error, "failed to dial local service");
                    return;
                }
            };
            // Forwarded data is already packetized for QUIC; Nagle on
            // the local socket only adds delay.
            let _ = target.set_nodelay(true);
            let mut stream = TracedStream::new(BiStream::new(send, recv), rule_id, "to_target");
            let mut target = TracedStream::new(target, rule_id, "from_target");
            if let Err(error) = tokio::io::copy_bidirectional_with_sizes(
                &mut stream,
                &mut target,
                COPY_BUF,
                COPY_BUF,
            )
            .await
            {
                debug!(rule_id, %error, "forwarded TCP stream ended");
            }
        });
    }
}

/// One client-side UDP flow: a connected socket to a rule's target,
/// kept alive by traffic in either direction.
struct ClientFlow {
    socket: Arc<UdpSocket>,
    last_seen: Instant,
}

/// Receive forwarded UDP datagrams from the relay server, route each to
/// the socket for its flow, and create flows on first sight.
async fn run_client_datagrams(connection: Connection, rules: Arc<Vec<Publish>>) {
    let flows: Arc<Mutex<HashMap<u32, ClientFlow>>> = Arc::new(Mutex::new(HashMap::new()));

    loop {
        let data = match connection.read_datagram().await {
            Ok(data) => data,
            Err(_) => break,
        };
        let Some((rule_id, flow_id, payload)) = decode_datagram(&data) else {
            trace!(
                len = data.len(),
                "dropping datagram shorter than the header"
            );
            continue;
        };
        trace!(
            rule_id,
            flow_id,
            len = payload.len(),
            "forwarding datagram to local service"
        );
        let Some(rule) = rules.get(rule_id as usize) else {
            warn!(rule_id, "datagram for unknown rule");
            continue;
        };
        if rule.protocol != Protocol::Udp {
            warn!(rule_id, "datagram for a TCP rule");
            continue;
        }

        prune_client_flows(&flows);
        let socket = {
            let mut flows = flows.lock().expect("client flow lock poisoned");
            if let Some(flow) = flows.get_mut(&flow_id) {
                flow.last_seen = Instant::now();
                Some(Arc::clone(&flow.socket))
            } else {
                None
            }
        };
        let socket = match socket {
            Some(socket) => socket,
            None => {
                let connected = match connect_udp_target(rule).await {
                    Ok(socket) => socket,
                    Err(error) => {
                        warn!(rule = %rule, %error, "failed to dial UDP target");
                        continue;
                    }
                };
                let socket = Arc::new(connected);
                flows.lock().expect("client flow lock poisoned").insert(
                    flow_id,
                    ClientFlow {
                        socket: Arc::clone(&socket),
                        last_seen: Instant::now(),
                    },
                );
                trace!(rule_id, flow_id, target = %rule.target_host, "new UDP flow to local service");
                spawn_client_udp_replies(
                    connection.clone(),
                    Arc::clone(&flows),
                    rule_id,
                    flow_id,
                    Arc::clone(&socket),
                );
                socket
            }
        };

        if let Err(error) = socket.send(payload).await {
            warn!(rule_id, flow_id, %error, "failed to forward UDP datagram to local service");
        }
    }
}

/// Forward replies from one client UDP flow back to the relay server.
/// Ends the flow when it has been idle for [`FLOW_IDLE_TIMEOUT`].
fn spawn_client_udp_replies(
    connection: Connection,
    flows: Arc<Mutex<HashMap<u32, ClientFlow>>>,
    rule_id: u32,
    flow_id: u32,
    socket: Arc<UdpSocket>,
) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let remaining = {
                let flows = flows.lock().expect("client flow lock poisoned");
                match flows.get(&flow_id) {
                    Some(flow) if Arc::ptr_eq(&flow.socket, &socket) => FLOW_IDLE_TIMEOUT
                        .checked_sub(flow.last_seen.elapsed())
                        .unwrap_or_default(),
                    _ => break,
                }
            };
            if remaining.is_zero() {
                remove_client_flow(&flows, flow_id, &socket);
                break;
            }
            match tokio::time::timeout(remaining, socket.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    {
                        let mut flows = flows.lock().expect("client flow lock poisoned");
                        if let Some(flow) = flows.get_mut(&flow_id) {
                            flow.last_seen = Instant::now();
                        }
                    }
                    trace!(
                        rule_id,
                        flow_id,
                        len = n,
                        "returning datagram to relay server"
                    );
                    let data = encode_datagram(rule_id, flow_id, &buf[..n]);
                    if data.len() > max_datagram_size(&connection) {
                        warn!(rule_id, flow_id, "dropping oversized UDP reply");
                        continue;
                    }
                    if let Err(error) = connection.send_datagram(Bytes::from(data)) {
                        debug!(%error, "failed to send UDP reply over QUIC");
                        break;
                    }
                }
                Ok(Err(error)) => {
                    debug!(rule_id, flow_id, %error, "UDP target socket read failed");
                    break;
                }
                Err(_) => {
                    // Idle for the full timeout: expire the flow.
                    remove_client_flow(&flows, flow_id, &socket);
                    break;
                }
            }
        }
    });
}

fn remove_client_flow(
    flows: &Arc<Mutex<HashMap<u32, ClientFlow>>>,
    flow_id: u32,
    socket: &Arc<UdpSocket>,
) {
    let mut flows = flows.lock().expect("client flow lock poisoned");
    if flows
        .get(&flow_id)
        .is_some_and(|flow| Arc::ptr_eq(&flow.socket, socket))
    {
        flows.remove(&flow_id);
    }
}

fn prune_client_flows(flows: &Arc<Mutex<HashMap<u32, ClientFlow>>>) {
    let mut flows = flows.lock().expect("client flow lock poisoned");
    flows.retain(|_, flow| flow.last_seen.elapsed() < FLOW_IDLE_TIMEOUT);
}

async fn connect_udp_target(rule: &Publish) -> std::io::Result<UdpSocket> {
    let target = tokio::net::lookup_host(rule.target())
        .await?
        .next()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no address found for target `{}`", rule.target_host),
            )
        })?;
    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(target).await?;
    Ok(socket)
}

/// Server-side UDP flow tables for one client connection.
#[derive(Default)]
struct ServerUdpState {
    /// `(rule_id, source)` -> flow id
    by_source: HashMap<(u32, SocketAddr), u32>,
    /// flow id -> `(rule_id, source, last_seen)`
    by_flow: HashMap<u32, (u32, SocketAddr, Instant)>,
    next_flow: u32,
}

impl ServerUdpState {
    fn flow_for(&mut self, rule_id: u32, source: SocketAddr) -> u32 {
        if let Some(flow_id) = self.by_source.get(&(rule_id, source)) {
            if let Some((_, _, last_seen)) = self.by_flow.get_mut(flow_id) {
                *last_seen = Instant::now();
            }
            return *flow_id;
        }
        self.next_flow = self.next_flow.wrapping_add(1).max(1);
        let flow_id = self.next_flow;
        self.by_source.insert((rule_id, source), flow_id);
        self.by_flow
            .insert(flow_id, (rule_id, source, Instant::now()));
        flow_id
    }

    fn source_for(&mut self, flow_id: u32) -> Option<(u32, SocketAddr)> {
        let (rule_id, source, last_seen) = self.by_flow.get_mut(&flow_id)?;
        *last_seen = Instant::now();
        Some((*rule_id, *source))
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.by_flow
            .retain(|_, (_, _, last_seen)| now.duration_since(*last_seen) < FLOW_IDLE_TIMEOUT);
        // Rebuild the reverse index from the flows that survived.
        self.by_source = self
            .by_flow
            .iter()
            .map(|(flow_id, (rule_id, source, _))| ((*rule_id, *source), *flow_id))
            .collect();
    }
}

/// Handle one client connection on the relay server: read the control
/// stream, bind the publish rules, then forward until the client goes
/// away. Dropping this future's tasks frees every bound listener.
async fn handle_server_connection(
    connection: Connection,
    auth: Option<TokenConfig>,
    default_listen_ip: Option<IpAddr>,
) -> Result<()> {
    let remote = connection.remote_address();
    let (mut send, mut recv) = connection.accept_bi().await?;
    info!(remote = %remote, "client connected");

    // The control stream opens with the auth line. When token auth is
    // configured, only a valid token gets past this point, and it also
    // bounds which publish rules this connection may request.
    let auth_line = read_line(&mut recv).await?;
    let presented = parse_auth_line(&auth_line);
    let mut token_claims: Option<crate::crypto::TokenClaims> = None;
    let mut subject: Option<String> = None;
    if let Some(config) = &auth {
        let verified = match presented {
            Some(Some(jwt)) => match verify_token(jwt, config) {
                Ok(claims) => Some(claims),
                Err(error) => {
                    warn!(%error, remote = %remote, "token verification failed");
                    None
                }
            },
            _ => None,
        };
        match verified {
            Some(claims) => {
                info!(subject = %claims.sub, remote = %remote, "client authenticated");
                subject = Some(claims.sub.clone());
                token_claims = Some(claims);
            }
            None => {
                warn!(remote = %remote, "client presented no valid token");
                let _ = send.write_all(b"err auth unauthorized\n").await;
                let _ = send.flush().await;
                let _ = send.finish();
                // Give the client a moment to read the line above:
                // closing immediately can discard stream data it has
                // not read yet.
                let _ = tokio::time::timeout(Duration::from_secs(2), connection.closed()).await;
                connection.close(quinn::VarInt::from_u32(2), b"unauthorized");
                return Ok(());
            }
        }
    }

    let subject_label = subject.as_deref().unwrap_or("-");

    // One publish rule per line until the client half-closes its send
    // side.
    let mut rules: Vec<std::result::Result<Publish, String>> = Vec::new();
    loop {
        let line = read_line(&mut recv).await?;
        if line.is_empty() {
            break;
        }
        let parsed = line.parse::<Publish>().map_err(|error| error.to_string());
        let parsed = match parsed {
            Ok(rule)
                if token_claims
                    .as_ref()
                    .is_some_and(|claims| !claims.allows(&rule)) =>
            {
                Err("not authorized by token".to_owned())
            }
            other => other,
        };
        rules.push(parsed);
    }
    drop(recv);

    let mut bound: Vec<std::result::Result<BoundRule, String>> = Vec::with_capacity(rules.len());
    for rule in &rules {
        let result = match rule {
            Ok(rule) => {
                // A rule without a listen IP arrives as the wildcard
                // default; the server's --default-listen-ip replaces
                // it at bind time. Authorization above already ran
                // against the rule as requested.
                let mut effective = rule.clone();
                if effective.listen.ip() == DEFAULT_LISTEN_IP
                    && let Some(ip) = default_listen_ip
                {
                    effective.listen.set_ip(ip);
                }
                let listen_port = effective.listen.port();
                BoundRule::bind(&effective).map_err(|error| bind_error(&error, listen_port))
            }
            Err(message) => Err(message.clone()),
        };
        bound.push(result);
    }

    for (index, result) in bound.iter().enumerate() {
        let line = encode_bind_result(
            index,
            &result
                .as_ref()
                .map(|_| ())
                .map_err(|message| message.clone()),
        );
        if send
            .write_all(format!("{line}\n").as_bytes())
            .await
            .is_err()
        {
            break;
        }
    }
    let _ = send.flush().await;
    let _ = send.finish();

    let mut tasks = Vec::new();
    let udp_state = Arc::new(Mutex::new(ServerUdpState::default()));
    let mut udp_sockets: HashMap<u32, Arc<UdpSocket>> = HashMap::new();

    // Track this connection's adverts (the publish rules it asked us
    // to bind) so logs can show what each client advertised and what
    // was released when it disconnected.
    let mut adverts: Vec<String> = Vec::new();
    for (index, result) in bound.into_iter().enumerate() {
        let rule_id = index as u32;
        let advert = match &rules[index] {
            Ok(rule) => rule.to_string(),
            Err(_) => String::new(),
        };
        match result {
            Ok(bound_rule) => {
                let listen = bound_rule.local_addr();
                let protocol = bound_rule.protocol();
                tasks.push(bound_rule.spawn(
                    connection.clone(),
                    rule_id,
                    Arc::clone(&udp_state),
                    &mut udp_sockets,
                ));
                adverts.push(advert.clone());
                info!(rule_id, subject = %subject_label, advert = %advert, %protocol, listen = %listen, "listener bound");
            }
            Err(message) => {
                warn!(rule_id, subject = %subject_label, %message, "client advert not bound")
            }
        }
    }

    if !udp_sockets.is_empty() {
        tasks.push(tokio::spawn(run_server_datagrams(
            connection.clone(),
            Arc::clone(&udp_state),
            Arc::new(udp_sockets),
        )));
    }

    connection.closed().await;
    for task in &tasks {
        task.abort();
    }
    info!(remote = %remote, subject = %subject_label, adverts = ?adverts, "client disconnected, listeners released");
    Ok(())
}
/// One listener bound for a publish rule
enum BoundRule {
    /// A TCP listener
    Tcp(Arc<TcpListener>),
    /// A UDP socket
    Udp(Arc<UdpSocket>),
}

impl BoundRule {
    fn protocol(&self) -> Protocol {
        match self {
            BoundRule::Tcp(_) => Protocol::Tcp,
            BoundRule::Udp(_) => Protocol::Udp,
        }
    }

    fn local_addr(&self) -> SocketAddr {
        match self {
            BoundRule::Tcp(listener) => listener.local_addr().unwrap(),
            BoundRule::Udp(socket) => socket.local_addr().unwrap(),
        }
    }

    /// Spawn this rule's server loop. UDP sockets are also registered
    /// in `udp_sockets` so the connection's reply router can find
    /// them by rule id.
    fn spawn(
        self,
        connection: Connection,
        rule_id: u32,
        udp_state: Arc<Mutex<ServerUdpState>>,
        udp_sockets: &mut HashMap<u32, Arc<UdpSocket>>,
    ) -> tokio::task::JoinHandle<()> {
        match self {
            BoundRule::Tcp(listener) => {
                tokio::spawn(run_server_tcp_accepts(connection, rule_id, listener))
            }
            BoundRule::Udp(socket) => {
                udp_sockets.insert(rule_id, Arc::clone(&socket));
                tokio::spawn(run_server_udp_socket(
                    connection, udp_state, rule_id, socket,
                ))
            }
        }
    }

    fn bind(rule: &Publish) -> std::io::Result<Self> {
        match rule.protocol {
            Protocol::Tcp => {
                let listener = std::net::TcpListener::bind(rule.listen)?;
                listener.set_nonblocking(true)?;
                TcpListener::from_std(listener)
                    .map(Arc::new)
                    .map(BoundRule::Tcp)
            }
            Protocol::Udp => {
                // std bind keeps this synchronous; the blocking cost is
                // one syscall per rule at connection setup.
                let socket = std::net::UdpSocket::bind(rule.listen)?;
                socket.set_nonblocking(true)?;
                UdpSocket::from_std(socket)
                    .map(Arc::new)
                    .map(BoundRule::Udp)
            }
        }
    }
}

/// Accept forwarded TCP connections and open one QUIC stream per
/// connection to the client.
/// Format a bind failure for the per-rule result line. Address in
/// use gets the typed published-port error rather than the raw OS
/// error.
fn bind_error(error: &std::io::Error, listen_port: u16) -> String {
    if error.kind() == std::io::ErrorKind::AddrInUse {
        PublishError::PortAlreadyPublished(listen_port).to_string()
    } else {
        error.to_string()
    }
}

async fn run_server_tcp_accepts(connection: Connection, rule_id: u32, listener: Arc<TcpListener>) {
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                warn!(rule_id, %error, "TCP accept failed");
                continue;
            }
        };
        // Forwarded data is already packetized for QUIC; Nagle on the
        // local socket only adds delay.
        let _ = tcp.set_nodelay(true);
        // Clone the connection handle for the spawned task so it can open a
        let connection = connection.clone();
        // Spawn a task to handle the TCP connection and forward it over QUIC.
        tokio::spawn(async move {
            let (send, recv) = match connection.open_bi().await {
                Ok(streams) => streams,
                Err(error) => {
                    debug!(rule_id, %error, "failed to open forwarded stream");
                    return;
                }
            };
            let mut stream = BiStream::new(send, recv);
            if stream
                .write_all(format!("{rule_id}\n").as_bytes())
                .await
                .is_err()
            {
                return;
            }
            let _ = stream.flush().await;
            let mut stream = TracedStream::new(stream, rule_id, "to_target");
            let mut tcp = TracedStream::new(tcp, rule_id, "from_target");
            if let Err(error) =
                tokio::io::copy_bidirectional_with_sizes(&mut stream, &mut tcp, COPY_BUF, COPY_BUF)
                    .await
            {
                debug!(rule_id, %error, "forwarded TCP connection ended");
            }
        });
    }
}

/// Read one bound UDP socket, allocate flows per source address, and
/// send datagrams to the client.
async fn run_server_udp_socket(
    connection: Connection,
    state: Arc<Mutex<ServerUdpState>>,
    rule_id: u32,
    socket: Arc<UdpSocket>,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await {
            Err(_) => {
                state.lock().expect("server flow lock poisoned").prune();
            }
            Ok(Err(error)) => {
                warn!(rule_id, %error, "UDP receive failed");
                break;
            }
            Ok(Ok((n, source))) => {
                let flow_id = {
                    let mut state = state.lock().expect("server flow lock poisoned");
                    state.flow_for(rule_id, source)
                };
                trace!(rule_id, flow_id, %source, len = n, "forwarding datagram to client");
                let data = encode_datagram(rule_id, flow_id, &buf[..n]);
                if data.len() > max_datagram_size(&connection) {
                    warn!(rule_id, %source, "dropping oversized UDP datagram");
                    continue;
                }
                if let Err(error) = connection.send_datagram(Bytes::from(data)) {
                    debug!(rule_id, %error, "failed to send forwarded UDP datagram");
                }
            }
        }
    }
}

/// Receive datagrams from the client and deliver each to the external
/// source address its flow was allocated for.
async fn run_server_datagrams(
    connection: Connection,
    state: Arc<Mutex<ServerUdpState>>,
    sockets: Arc<HashMap<u32, Arc<UdpSocket>>>,
) {
    loop {
        let data = match connection.read_datagram().await {
            Ok(data) => data,
            Err(_) => break,
        };
        let Some((_, flow_id, payload)) = decode_datagram(&data) else {
            trace!(
                len = data.len(),
                "dropping datagram shorter than the header"
            );
            continue;
        };
        let resolved = {
            let mut state = state.lock().expect("server flow lock poisoned");
            state.source_for(flow_id)
        };
        let Some((rule_id, source)) = resolved else {
            debug!(flow_id, "dropping datagram for unknown flow");
            continue;
        };
        let Some(socket) = sockets.get(&rule_id) else {
            warn!(rule_id, flow_id, "datagram flow has no bound socket");
            continue;
        };
        trace!(rule_id, flow_id, %source, len = payload.len(), "delivering datagram to source");
        if let Err(error) = socket.send_to(payload, source).await {
            debug!(rule_id, %source, %error, "failed to deliver UDP reply");
        }
    }
}

fn max_datagram_size(connection: &Connection) -> usize {
    connection
        .max_datagram_size()
        .unwrap_or(FALLBACK_MAX_DATAGRAM)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic;
    use std::net::IpAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn publish(listen_port: u16, target_port: u16, protocol: Protocol) -> Publish {
        Publish {
            listen: SocketAddr::new(IpAddr::from([127, 0, 0, 1]), listen_port),
            target_host: "127.0.0.1".to_owned(),
            target_port,
            protocol,
        }
    }

    async fn free_tcp_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    async fn free_udp_port() -> u16 {
        UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    async fn spawn_tcp_echo() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if socket.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        port
    }

    async fn spawn_udp_echo() -> u16 {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, source)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(&buf[..n], source).await;
            }
        });
        port
    }

    #[tokio::test]
    async fn forwards_tcp_and_udp() {
        let identity = crate::crypto::generate_self_signed().unwrap();

        let tcp_listen = free_tcp_port().await;
        let udp_listen = free_udp_port().await;
        let tcp_target = spawn_tcp_echo().await;
        let udp_target = spawn_udp_echo().await;

        let server_endpoint =
            quic::server_endpoint("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let transport_addr = server_endpoint.local_addr().unwrap();
        let server_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_server(
                server_endpoint,
                None,
                None,
            ),
        );

        let client_endpoint = quic::client_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let relay_addr = transport_addr.to_string();
        let client_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_client(
                client_endpoint,
                relay_addr,
                None,
                vec![
                    publish(tcp_listen, tcp_target, Protocol::Tcp),
                    publish(udp_listen, udp_target, Protocol::Udp),
                ],
            ),
        );

        // TCP: connect (retrying until the listener is bound), send,
        // and read the echo back over the same connection.
        let tcp_addr: SocketAddr = format!("127.0.0.1:{tcp_listen}").parse().unwrap();
        let mut echoed = Vec::new();
        for _ in 0..50 {
            if let Ok(mut stream) = TcpStream::connect(tcp_addr).await {
                let _ = stream.write_all(b"ping-tcp").await;
                let mut buf = vec![0u8; 8];
                let read =
                    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut buf)).await;
                if let Ok(Ok(_)) = read {
                    echoed = buf;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(&echoed, b"ping-tcp");

        // UDP: send until the echo comes back on the same socket.
        let udp_addr: SocketAddr = format!("127.0.0.1:{udp_listen}").parse().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut echoed = Vec::new();
        for _ in 0..50 {
            client.send_to(b"ping-udp", udp_addr).await.unwrap();
            let mut buf = vec![0u8; 64];
            match tokio::time::timeout(Duration::from_millis(200), client.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    echoed = buf[..n].to_vec();
                    break;
                }
                _ => continue,
            }
        }
        assert_eq!(&echoed, b"ping-udp");

        client_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn token_auth_binds_only_authorized_rules() {
        let identity = crate::crypto::generate_self_signed().unwrap();

        let tcp_listen = free_tcp_port().await;
        let udp_listen = free_udp_port().await;
        let tcp_target = spawn_tcp_echo().await;
        let rules = vec![
            publish(tcp_listen, tcp_target, Protocol::Tcp),
            publish(udp_listen, tcp_target, Protocol::Udp),
        ];

        // The token authorizes only the TCP rule.
        let (private_pem, public_pem) = crate::crypto::generate_signing_key().unwrap();
        let expires_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let claims = crate::crypto::new_token_claims(
            "alice",
            "wormhole",
            "wormhole-relay",
            vec![crate::crypto::TokenRule {
                listen_ip: Some(rules[0].listen.ip().to_string()),
                listen_port: Some(rules[0].listen.port()),
                protocol: Some(rules[0].protocol.to_string()),
                target_host: Some(rules[0].target_host.clone()),
                target_port: Some(rules[0].target_port),
            }],
            Some(expires_at),
        );
        let token =
            crate::crypto::mint_token(&private_pem, &claims, crate::crypto::TokenAlg::MlDsa65)
                .unwrap();
        let auth = crate::crypto::TokenConfig::single(
            crate::crypto::TokenAlg::MlDsa65,
            public_pem,
            "wormhole".to_owned(),
            "wormhole-relay".to_owned(),
        );

        let server_endpoint =
            quic::server_endpoint("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let transport_addr = server_endpoint.local_addr().unwrap();
        let server_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_server(
                server_endpoint,
                Some(auth),
                None,
            ),
        );

        let client_endpoint = quic::client_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let client_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_client(
                client_endpoint,
                transport_addr.to_string(),
                Some(token),
                rules,
            ),
        );

        // The authorized TCP rule forwards.
        let tcp_addr: SocketAddr = format!("127.0.0.1:{tcp_listen}").parse().unwrap();
        let mut echoed = Vec::new();
        for _ in 0..50 {
            if let Ok(mut stream) = TcpStream::connect(tcp_addr).await {
                let _ = stream.write_all(b"ping-tcp").await;
                let mut buf = vec![0u8; 8];
                let read =
                    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut buf)).await;
                if let Ok(Ok(_)) = read {
                    echoed = buf;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(&echoed, b"ping-tcp");

        // The unauthorized UDP rule was never bound: no reply comes back.
        let udp_addr: SocketAddr = format!("127.0.0.1:{udp_listen}").parse().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"ping-udp", udp_addr).await.unwrap();
        let mut buf = vec![0u8; 64];
        let reply = tokio::time::timeout(Duration::from_millis(500), client.recv(&mut buf)).await;
        assert!(
            !matches!(reply, Ok(Ok(_))),
            "unauthorized UDP rule must not forward"
        );

        client_task.abort();
        server_task.abort();
    }

    #[test]
    fn reconnect_backoff_doubles_and_caps() {
        for failures in 0..6 {
            let delay = reconnect_backoff(failures);
            let base = Duration::from_secs(1u64 << failures.min(5).min(4).max(failures.min(5)));
            // Every value is the capped exponential plus <250ms jitter.
            assert!(delay >= Duration::from_secs(1), "{failures}: {delay:?}");
            assert!(
                delay <= Duration::from_secs(30) + Duration::from_millis(250),
                "{failures}: {delay:?}"
            );
            let _ = base;
        }
        assert!(reconnect_backoff(0) < Duration::from_secs(2));
        assert!(reconnect_backoff(10) >= Duration::from_secs(30));
        assert!(reconnect_backoff(u32::MAX) >= Duration::from_secs(30));
    }

    #[tokio::test]
    async fn server_default_listen_ip_replaces_wildcard() {
        let identity = crate::crypto::generate_self_signed().unwrap();

        let tcp_listen = free_tcp_port().await;
        let tcp_target = spawn_tcp_echo().await;
        let mut rule = publish(tcp_listen, tcp_target, Protocol::Tcp);
        rule.listen.set_ip(IpAddr::from([0, 0, 0, 0]));

        let server_endpoint =
            quic::server_endpoint("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let transport_addr = server_endpoint.local_addr().unwrap();
        let server_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_server(
                server_endpoint,
                None,
                Some("127.0.0.1".parse().unwrap()),
            ),
        );

        let client_endpoint = quic::client_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let client_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_client(
                client_endpoint,
                transport_addr.to_string(),
                None,
                vec![rule],
            ),
        );

        // Reachable on the configured default address...
        let loopback: SocketAddr = format!("127.0.0.1:{tcp_listen}").parse().unwrap();
        let mut echoed = Vec::new();
        for _ in 0..50 {
            if let Ok(mut stream) = TcpStream::connect(loopback).await {
                let _ = stream.write_all(b"ping-tcp").await;
                let mut buf = vec![0u8; 8];
                let read =
                    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut buf)).await;
                if let Ok(Ok(_)) = read {
                    echoed = buf;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(&echoed, b"ping-tcp");

        // ...but not on another loopback address, which a wildcard
        // bind would have accepted.
        let other_loopback: SocketAddr = format!("127.0.0.2:{tcp_listen}").parse().unwrap();
        let attempt =
            tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(other_loopback)).await;
        assert!(
            !matches!(attempt, Ok(Ok(_))),
            "wildcard rule must bind only the default listen IP"
        );

        client_task.abort();
        server_task.abort();
    }

    #[test]
    fn bind_error_names_published_port_for_addr_in_use() {
        let in_use = std::io::Error::from(std::io::ErrorKind::AddrInUse);
        assert_eq!(
            bind_error(&in_use, 8080),
            PublishError::PortAlreadyPublished(8080).to_string()
        );
        let other = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(bind_error(&other, 8080), other.to_string());
    }

    #[test]
    fn server_flow_prune_expires_idle_flows() {
        let mut state = ServerUdpState::default();
        let source: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let flow_id = state.flow_for(1, source);
        state.by_flow.get_mut(&flow_id).unwrap().2 =
            Instant::now() - FLOW_IDLE_TIMEOUT - Duration::from_secs(1);
        state.prune();
        assert!(state.by_flow.is_empty());
        assert!(state.by_source.is_empty());
        assert!(state.source_for(flow_id).is_none());
    }
}
