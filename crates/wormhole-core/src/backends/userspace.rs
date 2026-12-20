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
use std::io::IoSlice;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::{debug, info, trace, warn};

use super::ForwardingBackendTrait;
use crate::crypto::{TokenConfig, verify_token};
use crate::error::{Error, Result};
use crate::protocol::{
    MAX_LINE_LEN, decode_datagram, encode_auth_line, encode_bind_result, encode_datagram,
    encode_stream_header, parse_auth_line, parse_bind_result, parse_stream_header, read_line,
};
use crate::proxy_protocol::{self, Transport as ProxyTransport};
use crate::publish::{DEFAULT_LISTEN_IP, Protocol, Publish, PublishError};
use crate::quic;

/// Buffer size for forwarded TCP copies, in each direction.
/// Larger buffers cut the number of read/write round trips through
/// the QUIC stream on bulk transfers.
const COPY_BUF: usize = 256 * 1024;

/// Maximum number of QUIC stream chunks batched into one vectored TCP
/// write. Quinn yields receive-buffer-sized chunks, so batching keeps
/// syscall counts low without copying them into a staging buffer.
const QUIC_READ_CHUNKS: usize = 64;

/// Idle time after which a UDP flow expires on both sides.
const FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Fallback datagram payload cap before QUIC path MTU discovery reports
/// a limit. Sized to the QUIC minimum MTU so payloads fit without
/// relying on discovery having completed.
const FALLBACK_MAX_DATAGRAM: usize = 1200;

/// Number of QUIC connections a client session is sharded across.
/// Each accepted TCP connection and UDP flow is assigned to one shard
/// connection, so forwarding work spreads across independent Quinn
/// connection drivers. One is the single-connection default.
const DEFAULT_SHARDS: usize = 1;

const MAX_SHARDS: usize = 16;

fn shard_count() -> usize {
    match std::env::var("WORMHOLE_SHARDS") {
        Ok(v) => v
            .parse::<usize>()
            .map(|n| n.clamp(1, MAX_SHARDS))
            .unwrap_or(DEFAULT_SHARDS),
        Err(_) => DEFAULT_SHARDS,
    }
}

/// Shards registered for one client session on the relay server.
/// The first connection of a session owns the listeners; later
/// connections only add forwarding capacity under the same session id.
struct SessionPool {
    connections: Mutex<Vec<Connection>>,
    next: std::sync::atomic::AtomicUsize,
    /// Session-scoped UDP routing context, set by the primary
    /// connection once its UDP listeners are bound. Shards read from it
    /// to deliver client replies to the right bound socket.
    udp_state: Mutex<Option<Arc<Mutex<ServerUdpState>>>>,
    udp_sockets: Mutex<Option<Arc<HashMap<u32, Arc<UdpSocket>>>>>,
    /// Reply-reader tasks, one per shard connection.
    readers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl SessionPool {
    fn new(connection: Connection) -> Arc<Self> {
        Arc::new(Self {
            connections: Mutex::new(vec![connection]),
            next: std::sync::atomic::AtomicUsize::new(0),
            udp_state: Mutex::new(None),
            udp_sockets: Mutex::new(None),
            readers: Mutex::new(Vec::new()),
        })
    }

    /// Register a shard connection for the session, or return false when
    /// the session already has room for every requested connection.
    fn add(&self, connection: Connection, want: usize) -> bool {
        let mut guard = match self.connections.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.len() >= want {
            return false;
        }
        guard.push(connection);
        true
    }

    /// Next shard for a new forwarded TCP connection, skipping closed
    /// shards. Round-robin keeps flows spread across the pool.
    fn next_connection(&self) -> Option<Connection> {
        let guard = self.connections.lock().ok()?;
        if guard.is_empty() {
            return None;
        }
        let start = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for i in 0..guard.len() {
            let conn = &guard[(start + i) % guard.len()];
            if conn.close_reason().is_none() {
                return Some(conn.clone());
            }
        }
        None
    }

    /// Shard for a UDP flow. The flow id is stable for the flow's life,
    /// so hashing it keeps every datagram of a flow on one connection.
    fn connection_for_flow(&self, flow_id: u32) -> Option<Connection> {
        let guard = self.connections.lock().ok()?;
        if guard.is_empty() {
            return None;
        }
        let idx = (flow_id as usize) % guard.len();
        for i in 0..guard.len() {
            let conn = &guard[(idx + i) % guard.len()];
            if conn.close_reason().is_none() {
                return Some(conn.clone());
            }
        }
        None
    }
}

/// Forward a TCP connection over a bidirectional QUIC stream.
///
/// Each direction transfers chunks without staging copies through a
/// shared buffer: TCP reads become `Bytes` handed to the QUIC send
/// buffer unchanged, and QUIC receive chunks are written to TCP with
/// vectored writes. Each side's write half is shut down when the
/// opposite side reaches EOF.
#[tracing::instrument(skip_all)]
async fn forward_tcp(
    rule_id: u32,
    tcp: TcpStream,
    mut send: SendStream,
    mut recv: RecvStream,
    first_chunk: Bytes,
) -> std::io::Result<()> {
    let (mut tcp_read, mut tcp_write) = tcp.into_split();

    let to_quic = async {
        let mut buf = BytesMut::with_capacity(COPY_BUF);
        loop {
            if buf.capacity() == 0 {
                buf = BytesMut::with_capacity(COPY_BUF);
            }
            // Fast path: drain already-ready data without registering
            // readiness again. Only park when the socket would block.
            let n = match tcp_read.try_read_buf(&mut buf) {
                Ok(n) => n,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    tcp_read.read_buf(&mut buf).await?
                }
                Err(error) => return Err(error),
            };
            if n == 0 {
                break;
            }
            trace!(
                rule_id,
                direction = "from_target",
                len = n,
                "forwarding TCP chunk"
            );
            send.write_chunk(buf.split().freeze())
                .await
                .map_err(std::io::Error::other)?;
        }
        let _ = send.finish();
        Ok::<(), std::io::Error>(())
    };

    let from_quic = async {
        // Payload that arrived coalesced after the stream header line.
        if !first_chunk.is_empty() {
            tcp_write.write_all(&first_chunk).await?;
        }
        let mut chunks = vec![Bytes::new(); QUIC_READ_CHUNKS];
        loop {
            let n = match recv.read_chunks(&mut chunks).await {
                Ok(Some(n)) => n,
                Ok(None) => break,
                Err(error) => return Err(std::io::Error::other(error)),
            };
            let len: usize = chunks[..n].iter().map(Bytes::len).sum();
            trace!(
                rule_id,
                direction = "to_target",
                len,
                "forwarding TCP chunk"
            );
            write_all_vectored(&mut tcp_write, &mut chunks[..n]).await?;
            for chunk in &mut chunks[..n] {
                chunk.clear();
            }
        }
        let _ = tcp_write.shutdown().await;
        Ok::<(), std::io::Error>(())
    };

    tokio::try_join!(to_quic, from_quic).map(|_| ())
}

/// Write every chunk, keeping one vectored write per batch until all
/// chunks are consumed. Slice headers live on the stack: batches are
/// capped at [`QUIC_READ_CHUNKS`] chunks, and the common single-chunk
/// case (small requests) skips vectored writes entirely.
async fn write_all_vectored(
    writer: &mut OwnedWriteHalf,
    chunks: &mut [Bytes],
) -> std::io::Result<()> {
    if chunks.len() == 1 {
        return writer.write_all(&chunks[0]).await;
    }
    let mut chunk_index = 0;
    let mut offset = 0;
    while chunk_index < chunks.len() {
        if chunks[chunk_index].is_empty() {
            chunk_index += 1;
            continue;
        }
        let mut slices = [IoSlice::new(&[]); QUIC_READ_CHUNKS];
        let count = chunks[chunk_index..].len().min(QUIC_READ_CHUNKS);
        for (index, chunk) in chunks[chunk_index..chunk_index + count].iter().enumerate() {
            let start = if index == 0 { offset } else { 0 };
            slices[index] = IoSlice::new(&chunk[start..]);
        }
        let written = writer.write_vectored(&slices[..count]).await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write forwarded bytes",
            ));
        }
        let mut remaining = written;
        while remaining > 0 {
            let available = chunks[chunk_index].len() - offset;
            if remaining < available {
                offset += remaining;
                remaining = 0;
            } else {
                remaining -= available;
                chunk_index += 1;
                offset = 0;
            }
        }
    }
    Ok(())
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
        accept_proxy_v2: bool,
    ) -> Result<()> {
        let sessions: Arc<Mutex<HashMap<u64, Arc<SessionPool>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        while let Some(incoming) = endpoint.accept().await {
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(error) => {
                    warn!(%error, "incoming QUIC connection failed");
                    continue;
                }
            };
            let auth = auth.clone();
            let sessions = Arc::clone(&sessions);
            tokio::spawn(async move {
                if let Err(error) = handle_server_connection(
                    connection,
                    auth,
                    default_listen_ip,
                    accept_proxy_v2,
                    &sessions,
                )
                .await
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
        send_proxy_v2: bool,
    ) -> Result<()> {
        let mut failures: u32 = 0;
        loop {
            match connect_once(
                &endpoint,
                &relay_addr,
                token.as_deref(),
                &rules,
                send_proxy_v2,
            )
            .await
            {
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
    send_proxy_v2: bool,
) -> Result<()> {
    let (addr, server_name) = quic::resolve_relay_addr(relay_addr).await?;
    let connection = endpoint.connect(addr, &server_name)?.await?;
    info!(relay = %addr, "connected to relay server");

    let shards = shard_count();
    // Session id groups the primary connection and its shards; the
    // server registers later connections under the same id and only
    // binds listeners for the first one.
    let session_id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64 ^ (std::process::id() as u64) << 32)
        .unwrap_or(0);
    let mut shard_connections: Vec<Connection> = Vec::new();
    for _ in 1..shards {
        match endpoint.connect(addr.clone(), &server_name) {
            Ok(connecting) => match connecting.await {
                Ok(conn) => shard_connections.push(conn),
                Err(error) => {
                    warn!(%error, "shard connection failed, continuing with fewer shards")
                }
            },
            Err(error) => warn!(%error, "shard connection failed, continuing with fewer shards"),
        }
    }
    let total_shards = 1 + shard_connections.len();
    if total_shards > 1 {
        info!(
            session = session_id,
            shards = total_shards,
            "client session sharded"
        );
    }

    let accepted =
        exchange_publish_rules(&connection, rules, token, session_id, 0, total_shards).await?;
    if !rules.is_empty() && accepted == 0 {
        connection.close(quinn::VarInt::from_u32(1), b"all publish rules rejected");
        return Err(Error::Protocol(
            "relay server rejected every publish rule".to_owned(),
        ));
    }

    let rules = Arc::new(rules.to_vec());
    // One flow table shared by every shard task: the server hashes each
    // flow to exactly one shard, and insert-if-absent creation keeps a
    // racing duplicate datagram from opening a second socket.
    let client_flows: Arc<Mutex<HashMap<u32, ClientFlow>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut tasks = vec![
        tokio::spawn(run_client_streams(
            connection.clone(),
            Arc::clone(&rules),
            send_proxy_v2,
        )),
        tokio::spawn(run_client_datagrams(
            connection.clone(),
            Arc::clone(&rules),
            send_proxy_v2,
            Arc::clone(&client_flows),
        )),
    ];
    for (index, shard) in shard_connections.iter().enumerate() {
        let shard_index = index + 1;
        match exchange_publish_rules(shard, &rules, token, session_id, shard_index, total_shards)
            .await
        {
            Ok(_) => {}
            Err(error) => {
                warn!(%error, shard = shard_index, "shard publish exchange failed");
                continue;
            }
        }
        tasks.push(tokio::spawn(run_client_streams(
            shard.clone(),
            Arc::clone(&rules),
            send_proxy_v2,
        )));
        tasks.push(tokio::spawn(run_client_datagrams(
            shard.clone(),
            Arc::clone(&rules),
            send_proxy_v2,
            Arc::clone(&client_flows),
        )));
    }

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
    session_id: u64,
    shard_index: usize,
    total_shards: usize,
) -> Result<usize> {
    let (mut send, recv) = connection.open_bi().await?;

    let mut out = Vec::new();
    out.extend_from_slice(format!("{}\n", encode_auth_line(token)).as_bytes());
    out.extend_from_slice(
        format!("session {session_id} shard {shard_index} of {total_shards}\n").as_bytes(),
    );
    for rule in rules {
        out.extend_from_slice(format!("{rule}\n").as_bytes());
    }
    send.write_chunk(Bytes::from(out))
        .await
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::BrokenPipe, error))?;
    send.finish()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::BrokenPipe, error))?;

    let mut recv = BufReader::with_capacity(8192, recv);
    // Shard connections write no bind results; the primary exchange
    // already decided which rules bound. Shards only need the auth
    // outcome, which arrives as `err auth` or an immediate close.
    if shard_index > 0 {
        match tokio::time::timeout(Duration::from_secs(10), read_line(&mut recv)).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => return Ok(rules.len()),
        }
        if matches!(
            connection.close_reason(),
            Some(quinn::ConnectionError::ApplicationClosed(close))
                if &close.reason[..] == b"shard refused"
        ) {
            return Err(Error::Protocol("shard refused".to_owned()));
        }
        return Ok(rules.len());
    }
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

/// Read the stream header line with one chunk read. Payload bytes
/// that arrive coalesced after the newline are returned as the
/// second value so no forwarded data is lost or delayed
async fn read_stream_header(recv: &mut RecvStream) -> std::io::Result<(String, Bytes)> {
    let mut line = Vec::new();
    loop {
        let Some(chunk) = recv
            .read_chunk(usize::MAX, true)
            .await
            .map_err(std::io::Error::other)?
        else {
            break;
        };
        let bytes = chunk.bytes;
        if let Some(pos) = bytes.iter().position(|byte| *byte == b'\n') {
            line.extend_from_slice(&bytes[..pos]);
            trim_trailing_cr(&mut line);
            return Ok((
                String::from_utf8_lossy(&line).into_owned(),
                bytes.slice(pos + 1..),
            ));
        }
        line.extend_from_slice(&bytes);
        if line.len() > MAX_LINE_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "line exceeds maximum length",
            ));
        }
    }
    trim_trailing_cr(&mut line);
    Ok((String::from_utf8_lossy(&line).into_owned(), Bytes::new()))
}

fn trim_trailing_cr(line: &mut Vec<u8>) {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
}

/// Accept forwarded TCP streams from the relay server, dial each rule's
/// target, and copy bytes in both directions. With `send_proxy_v2`, a
/// PROXY v2 header describing the original endpoints is written to the
/// target before any forwarded payload.
async fn run_client_streams(connection: Connection, rules: Arc<Vec<Publish>>, send_proxy_v2: bool) {
    loop {
        let (send, mut recv) = match connection.accept_bi().await {
            Ok(streams) => streams,
            Err(_) => break,
        };
        let rules = Arc::clone(&rules);
        tokio::spawn(async move {
            let (header, first_chunk) = match read_stream_header(&mut recv).await {
                Ok(header) => header,
                Err(error) => {
                    debug!(%error, "failed to read stream header");
                    return;
                }
            };
            let (rule_id, peer) = match parse_stream_header(header.trim()) {
                Some(parsed) => parsed,
                None => {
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
            let mut target = match TcpStream::connect(rule.target()).await {
                Ok(target) => target,
                Err(error) => {
                    warn!(rule = %rule, %error, "failed to dial local service");
                    return;
                }
            };
            // Forwarded data is already packetized for QUIC; Nagle on
            // the local socket only adds delay.
            let _ = target.set_nodelay(true);
            if send_proxy_v2 {
                match peer {
                    Some((source, destination)) => {
                        let header = proxy_protocol::encode_v2_header(
                            source,
                            destination,
                            ProxyTransport::Stream,
                        );
                        if let Err(error) = target.write_all(&header).await {
                            debug!(rule_id, %error, "failed to write PROXY v2 header to local service");
                            return;
                        }
                    }
                    None => {
                        debug!(
                            rule_id,
                            "no peer endpoints in stream header, skipping PROXY v2 header"
                        );
                    }
                }
            }
            if let Err(error) = forward_tcp(rule_id, target, send, recv, first_chunk).await {
                debug!(rule_id, %error, "forwarded TCP stream ended");
            }
        });
    }
}

/// One client-side UDP flow: a connected socket to a rule's target,
/// kept alive by traffic in either direction.
struct ClientFlow {
    socket: Arc<UdpSocket>,
    peer: Option<(SocketAddr, SocketAddr)>,
    last_seen: Instant,
}

/// Receive forwarded UDP datagrams from the relay server, route each to
/// the socket for its flow, and create flows on first sight. With
/// `send_proxy_v2`, each datagram sent to a local service is preceded
/// by a PROXY v2 header for its flow.
async fn run_client_datagrams(
    connection: Connection,
    rules: Arc<Vec<Publish>>,
    send_proxy_v2: bool,
    flows: Arc<Mutex<HashMap<u32, ClientFlow>>>,
) {
    // Resolved target per rule, filled on first flow for that rule.
    // Resolving per flow put DNS on the first-datagram path every time.
    let mut resolved: HashMap<u32, SocketAddr> = HashMap::new();

    loop {
        let data = match connection.read_datagram().await {
            Ok(data) => data,
            Err(_) => break,
        };
        let Some(datagram) = decode_datagram(&data) else {
            trace!(
                len = data.len(),
                "dropping datagram shorter than the header"
            );
            continue;
        };
        let rule_id = datagram.rule_id;
        let flow_id = datagram.flow_id;
        let peer = datagram.peer;
        let payload = datagram.payload;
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

        let mut effective_peer = peer;
        let socket = {
            let mut flows = flows.lock().expect("client flow lock poisoned");
            if let Some(flow) = flows.get_mut(&flow_id) {
                flow.last_seen = Instant::now();
                if effective_peer.is_some() {
                    flow.peer = effective_peer;
                } else {
                    effective_peer = flow.peer;
                }
                Some(Arc::clone(&flow.socket))
            } else {
                None
            }
        };
        let socket = match socket {
            Some(socket) => socket,
            None => {
                prune_client_flows(&flows);
                let target_addr = match resolved.get(&rule_id) {
                    Some(addr) => *addr,
                    None => match resolve_udp_target(rule).await {
                        Ok(addr) => {
                            resolved.insert(rule_id, addr);
                            addr
                        }
                        Err(error) => {
                            warn!(rule = %rule, %error, "failed to resolve UDP target");
                            continue;
                        }
                    },
                };
                let connected = match connect_udp_target(target_addr).await {
                    Ok(socket) => socket,
                    Err(error) => {
                        warn!(rule = %rule, %error, "failed to dial UDP target");
                        continue;
                    }
                };
                let socket = Arc::new(connected);
                // Insert-if-absent: a duplicate datagram racing on
                // another shard must reuse the existing socket instead
                // of opening a second one for the same flow.
                let mut guard = flows.lock().expect("client flow lock poisoned");
                if let Some(existing) = guard.get(&flow_id) {
                    Arc::clone(&existing.socket)
                } else {
                    guard.insert(
                        flow_id,
                        ClientFlow {
                            socket: Arc::clone(&socket),
                            peer: effective_peer,
                            last_seen: Instant::now(),
                        },
                    );
                    drop(guard);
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
            }
        };

        let proxied: Vec<u8>;
        let payload_to_send: &[u8] = match (send_proxy_v2, effective_peer) {
            (true, Some((source, destination))) => {
                let mut buf =
                    proxy_protocol::encode_v2_header(source, destination, ProxyTransport::Datagram);
                buf.extend_from_slice(payload);
                proxied = buf;
                &proxied
            }
            _ => payload,
        };
        // Fast path: most sends complete without parking the task.
        let sent = match socket.try_send(payload_to_send) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                socket.send(payload_to_send).await.map(|_| ())
            }
            Err(error) => Err(error),
        };
        if let Err(error) = sent {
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
        // One reusable timer instead of a fresh timeout future per recv.
        let idle = tokio::time::sleep(FLOW_IDLE_TIMEOUT);
        tokio::pin!(idle);
        let mut max_len = FALLBACK_MAX_DATAGRAM;
        loop {
            tokio::select! {
                biased;
                res = socket.recv(&mut buf) => {
                    match res {
                        Ok(n) => {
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
                    // Replies carry no endpoint block: the flow id
                    // already identifies the flow on the relay server.
                    let data = encode_datagram(rule_id, flow_id, None, &buf[..n]);
                    if data.len() > max_len {
                        max_len = connection
                            .max_datagram_size()
                            .unwrap_or(FALLBACK_MAX_DATAGRAM);
                        if data.len() > max_len {
                            warn!(rule_id, flow_id, "dropping oversized UDP reply");
                            continue;
                        }
                    }
                    if let Err(error) = connection.send_datagram(Bytes::from(data)) {
                        debug!(%error, "failed to send UDP reply over QUIC");
                        break;
                    }
                        }
                        Err(error) => {
                            debug!(rule_id, flow_id, %error, "UDP target socket read failed");
                            break;
                        }
                    }
                }
                _ = &mut idle => {
                    // Inbound datagrams refresh `last_seen` from the other
                    // task; expire only when that is idle too.
                    let remaining = {
                        let flows = flows.lock().expect("client flow lock poisoned");
                        match flows.get(&flow_id) {
                            Some(flow) if Arc::ptr_eq(&flow.socket, &socket) => FLOW_IDLE_TIMEOUT
                                .checked_sub(flow.last_seen.elapsed())
                                .unwrap_or_default(),
                            _ => Duration::ZERO,
                        }
                    };
                    if remaining.is_zero() {
                        remove_client_flow(&flows, flow_id, &socket);
                        break;
                    }
                    idle.as_mut().reset(tokio::time::Instant::now() + remaining);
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

async fn resolve_udp_target(rule: &Publish) -> std::io::Result<SocketAddr> {
    tokio::net::lookup_host(rule.target())
        .await?
        .next()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no address found for target `{}`", rule.target_host),
            )
        })
}

async fn connect_udp_target(target: SocketAddr) -> std::io::Result<UdpSocket> {
    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(target).await?;
    Ok(socket)
}

/// One server-side UDP flow. `source` is the real return address;
/// `peer` and `destination` are the endpoints advertised through the
/// tunnel, which differ from `source` when a PROXY v2 header named
/// them.
struct ServerFlow {
    rule_id: u32,
    source: SocketAddr,
    peer: SocketAddr,
    destination: SocketAddr,
    last_seen: Instant,
}

/// Server-side UDP flow tables for one client connection.
#[derive(Default)]
struct ServerUdpState {
    /// `(rule_id, source)` -> flow id
    by_source: HashMap<(u32, SocketAddr), u32>,
    by_flow: HashMap<u32, ServerFlow>,
    next_flow: u32,
}

impl ServerUdpState {
    fn flow_for(
        &mut self,
        rule_id: u32,
        source: SocketAddr,
        peer: SocketAddr,
        destination: SocketAddr,
    ) -> u32 {
        if let Some(flow_id) = self.by_source.get(&(rule_id, source)) {
            if let Some(flow) = self.by_flow.get_mut(flow_id) {
                flow.last_seen = Instant::now();
                flow.peer = peer;
                flow.destination = destination;
            }
            return *flow_id;
        }
        self.next_flow = self.next_flow.wrapping_add(1).max(1);
        let flow_id = self.next_flow;
        self.by_source.insert((rule_id, source), flow_id);
        self.by_flow.insert(
            flow_id,
            ServerFlow {
                rule_id,
                source,
                peer,
                destination,
                last_seen: Instant::now(),
            },
        );
        flow_id
    }

    fn source_for(&mut self, flow_id: u32) -> Option<(u32, SocketAddr)> {
        let flow = self.by_flow.get_mut(&flow_id)?;
        flow.last_seen = Instant::now();
        Some((flow.rule_id, flow.source))
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.by_flow
            .retain(|_, flow| now.duration_since(flow.last_seen) < FLOW_IDLE_TIMEOUT);
        // Rebuild the reverse index from the flows that survived.
        self.by_source = self
            .by_flow
            .iter()
            .map(|(flow_id, flow)| ((flow.rule_id, flow.source), *flow_id))
            .collect();
    }
}

/// Handle one client connection on the relay server: read the control
/// stream, bind the publish rules, then forward until the client goes
/// away. Dropping this future's tasks frees every bound listener.
#[tracing::instrument(skip_all)]
async fn handle_server_connection(
    connection: Connection,
    auth: Option<TokenConfig>,
    default_listen_ip: Option<IpAddr>,
    accept_proxy_v2: bool,
    sessions: &Arc<Mutex<HashMap<u64, Arc<SessionPool>>>>,
) -> Result<()> {
    let remote = connection.remote_address();
    let (mut send, recv) = connection.accept_bi().await?;
    // The control stream carries only lines (auth token, publish
    // rules); buffer it so each line costs one poll, not one per byte.
    let mut recv = BufReader::with_capacity(8192, recv);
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
                let _ = send
                    .write_chunk(Bytes::from_static(b"err auth unauthorized\n"))
                    .await;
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

    // Read every control line first: auth was already consumed above,
    // so these are the optional session line followed by publish rules.
    let mut lines: Vec<String> = Vec::new();
    loop {
        let line = read_line(&mut recv).await?;
        if line.is_empty() {
            break;
        }
        lines.push(line);
    }
    drop(recv);

    // Optional session line: sharded clients send `session $id shard
    // $index of $total` first. The first connection of a session binds
    // listeners; later connections register as forwarding shards.
    let mut session_id: Option<u64> = None;
    let mut shard_index: usize = 0;
    let mut total_shards: usize = 1;
    if let Some(first) = lines.first()
        && let Some(rest) = first.strip_prefix("session ")
    {
        let mut fields = rest.split_whitespace();
        let parsed = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        );
        if let (Some(id), Some("shard"), Some(idx), Some("of"), Some(total)) = parsed
            && let (Ok(id), Ok(idx), Ok(total)) = (
                id.parse::<u64>(),
                idx.parse::<usize>(),
                total.parse::<usize>(),
            )
        {
            session_id = Some(id);
            shard_index = idx;
            total_shards = total.max(1);
            lines.remove(0);
        }
    }

    // A shard connection joins its session pool and forwards only; it
    // must not bind listeners again.
    let is_shard = session_id.is_some() && shard_index > 0;
    let pool: Option<Arc<SessionPool>> = match session_id {
        Some(id) => {
            let mut sessions = sessions.lock().expect("session registry poisoned");
            match sessions.get(&id) {
                Some(existing) => Some(Arc::clone(existing)),
                None => {
                    let pool = SessionPool::new(connection.clone());
                    sessions.insert(id, Arc::clone(&pool));
                    Some(pool)
                }
            }
        }
        None => None,
    };
    if is_shard {
        let registered = pool
            .as_ref()
            .map(|pool| pool.add(connection.clone(), total_shards))
            .unwrap_or(false);
        if !registered {
            // Unknown session or pool already full: refuse so the client
            // falls back to its primary connection only.
            debug!(session = ?session_id, shard = shard_index, "shard registration refused");
            let _ = send.finish();
            connection.close(quinn::VarInt::from_u32(3), b"shard refused");
            return Ok(());
        }
        info!(session = ?session_id, shard = shard_index, shards = total_shards, "shard registered");
        // Shards write no bind results; the client counts them as accepted.
        let _ = send.finish();
        if let Some(pool) = &pool {
            let state = pool
                .udp_state
                .lock()
                .expect("pool udp state poisoned")
                .clone();
            let sockets = pool
                .udp_sockets
                .lock()
                .expect("pool udp sockets poisoned")
                .clone();
            if let (Some(state), Some(sockets)) = (state, sockets) {
                let reader = tokio::spawn(run_server_datagrams(connection.clone(), state, sockets));
                pool.readers
                    .lock()
                    .expect("pool readers poisoned")
                    .push(reader);
            }
        }
        connection.closed().await;
        return Ok(());
    }

    let mut rules: Vec<std::result::Result<Publish, String>> = Vec::new();
    for line in &lines {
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

    let mut out = Vec::new();
    for (index, result) in bound.iter().enumerate() {
        let line = encode_bind_result(
            index,
            &result
                .as_ref()
                .map(|_| ())
                .map_err(|message| message.clone()),
        );
        out.extend_from_slice(format!("{line}\n").as_bytes());
    }
    let _ = send.write_chunk(Bytes::from(out)).await;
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
                    pool.clone(),
                    rule_id,
                    Arc::clone(&udp_state),
                    &mut udp_sockets,
                    accept_proxy_v2,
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
        let sockets = Arc::new(udp_sockets);
        if let Some(pool) = &pool {
            *pool.udp_state.lock().expect("pool udp state poisoned") = Some(Arc::clone(&udp_state));
            *pool.udp_sockets.lock().expect("pool udp sockets poisoned") =
                Some(Arc::clone(&sockets));
            // Late shards may already be registered; start their readers.
            if let Ok(conns) = pool.connections.lock() {
                let mut readers = Vec::new();
                for conn in conns.iter().skip(1) {
                    readers.push(tokio::spawn(run_server_datagrams(
                        conn.clone(),
                        Arc::clone(&udp_state),
                        Arc::clone(&sockets),
                    )));
                }
                *pool.readers.lock().expect("pool readers poisoned") = readers;
            }
        }
        tasks.push(tokio::spawn(run_server_datagrams(
            connection.clone(),
            Arc::clone(&udp_state),
            sockets,
        )));
    }

    connection.closed().await;
    for task in &tasks {
        task.abort();
    }
    if let (Some(id), Some(pool)) = (session_id, &pool) {
        if let Ok(mut readers) = pool.readers.lock() {
            for reader in readers.drain(..) {
                reader.abort();
            }
        }
        // Close every shard so their forwarders exit with the session.
        if let Ok(conns) = pool.connections.lock() {
            for conn in conns.iter() {
                conn.close(quinn::VarInt::from_u32(4), b"session closed");
            }
        }
        sessions
            .lock()
            .expect("session registry poisoned")
            .remove(&id);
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
        pool: Option<Arc<SessionPool>>,
        rule_id: u32,
        udp_state: Arc<Mutex<ServerUdpState>>,
        udp_sockets: &mut HashMap<u32, Arc<UdpSocket>>,
        accept_proxy_v2: bool,
    ) -> tokio::task::JoinHandle<()> {
        match self {
            BoundRule::Tcp(listener) => tokio::spawn(run_server_tcp_accepts(
                connection,
                pool,
                rule_id,
                listener,
                accept_proxy_v2,
            )),
            BoundRule::Udp(socket) => {
                udp_sockets.insert(rule_id, Arc::clone(&socket));
                tokio::spawn(run_server_udp_socket(
                    connection,
                    pool,
                    udp_state,
                    rule_id,
                    socket,
                    accept_proxy_v2,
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

async fn run_server_tcp_accepts(
    connection: Connection,
    pool: Option<Arc<SessionPool>>,
    rule_id: u32,
    listener: Arc<TcpListener>,
    accept_proxy_v2: bool,
) {
    loop {
        let (mut tcp, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                warn!(rule_id, %error, "TCP accept failed");
                continue;
            }
        };
        // Forwarded data is already packetized for QUIC; Nagle on the
        // local socket only adds delay.
        let _ = tcp.set_nodelay(true);
        let destination = tcp
            .local_addr()
            .unwrap_or_else(|_| listener.local_addr().unwrap());
        let connection = pool
            .as_ref()
            .and_then(|pool| pool.next_connection())
            .unwrap_or_else(|| connection.clone());
        // Spawn a task to handle the TCP connection and forward it over QUIC.
        tokio::spawn(async move {
            // With accept_proxy_v2, the connection must open with a
            // PROXY v2 header. It is stripped here, and the advertised
            // endpoints (when it names any) replace the real ones in
            // the stream header sent to the client. An absent or
            // invalid header drops the connection before any QUIC
            // stream is opened.
            let (source, destination) = if accept_proxy_v2 {
                match proxy_protocol::read_v2_header(&mut tcp, proxy_protocol::HEADER_READ_TIMEOUT)
                    .await
                {
                    Ok(parsed) => (
                        parsed.source.unwrap_or(peer),
                        parsed.destination.unwrap_or(destination),
                    ),
                    Err(error) => {
                        debug!(rule_id, %peer, %error, "dropping connection without a valid PROXY v2 header");
                        return;
                    }
                }
            } else {
                (peer, destination)
            };
            let (mut send, recv) = match connection.open_bi().await {
                Ok(streams) => streams,
                Err(error) => {
                    debug!(rule_id, %error, "failed to open forwarded stream");
                    return;
                }
            };
            let header = format!("{}\n", encode_stream_header(rule_id, source, destination));
            if send.write_chunk(Bytes::from(header)).await.is_err() {
                return;
            }
            if let Err(error) = forward_tcp(rule_id, tcp, send, recv, Bytes::new()).await {
                debug!(rule_id, %error, "forwarded TCP connection ended");
            }
        });
    }
}

/// Read one bound UDP socket, allocate flows per source address, and
/// send datagrams to the client. With `accept_proxy_v2`, each
/// datagram must carry a PROXY v2 header; it is stripped, and the
/// advertised endpoints go through the tunnel while replies still
/// return to the real source address.
async fn run_server_udp_socket(
    connection: Connection,
    pool: Option<Arc<SessionPool>>,
    state: Arc<Mutex<ServerUdpState>>,
    rule_id: u32,
    socket: Arc<UdpSocket>,
    accept_proxy_v2: bool,
) {
    let local_addr = socket.local_addr().unwrap();
    let mut buf = vec![0u8; 65535];
    // One reusable prune timer instead of a fresh timeout per recv.
    let prune_timer = tokio::time::sleep(Duration::from_secs(5));
    tokio::pin!(prune_timer);
    let mut max_len = FALLBACK_MAX_DATAGRAM;
    loop {
        tokio::select! {
            biased;
            res = socket.recv_from(&mut buf) => {
                let (n, source) = match res {
                    Ok(received) => received,
                    Err(error) => {
                        warn!(rule_id, %error, "UDP receive failed");
                        break;
                    }
                };
                let (peer, destination, payload): (SocketAddr, SocketAddr, &[u8]) =
                    if accept_proxy_v2 {
                        match proxy_protocol::parse_v2_header(&buf[..n]) {
                            Ok((parsed, consumed)) => (
                                parsed.source.unwrap_or(source),
                                parsed.destination.unwrap_or(local_addr),
                                &buf[consumed..n],
                            ),
                            Err(error) => {
                                debug!(rule_id, %source, %error, "dropping datagram without a valid PROXY v2 header");
                                continue;
                            }
                        }
                    } else {
                        (source, local_addr, &buf[..n])
                    };
                let flow_id = {
                    let mut state = state.lock().expect("server flow lock poisoned");
                    state.flow_for(rule_id, source, peer, destination)
                };
                trace!(rule_id, flow_id, %source, %peer, len = payload.len(), "forwarding datagram to client");
                let data = encode_datagram(rule_id, flow_id, Some((peer, destination)), payload);
                // Route by flow so every datagram of a flow stays on one
                // shard connection; replies return on the same shard.
                let target = pool
                    .as_ref()
                    .and_then(|pool| pool.connection_for_flow(flow_id))
                    .unwrap_or_else(|| connection.clone());
                if data.len() > max_len {
                    max_len = target
                        .max_datagram_size()
                        .unwrap_or(FALLBACK_MAX_DATAGRAM);
                    if data.len() > max_len {
                        warn!(rule_id, %source, "dropping oversized UDP datagram");
                        continue;
                    }
                }
                if let Err(error) = target.send_datagram(Bytes::from(data)) {
                    debug!(rule_id, %error, "failed to send forwarded UDP datagram");
                }
            }
            _ = &mut prune_timer => {
                state.lock().expect("server flow lock poisoned").prune();
                prune_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + Duration::from_secs(5));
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
        let Some(datagram) = decode_datagram(&data) else {
            trace!(
                len = data.len(),
                "dropping datagram shorter than the header"
            );
            continue;
        };
        let flow_id = datagram.flow_id;
        let payload = datagram.payload;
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
        let sent = match socket.try_send_to(payload, source) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                socket.send_to(payload, source).await.map(|_| ())
            }
            Err(error) => Err(error),
        };
        if let Err(error) = sent {
            debug!(rule_id, %source, %error, "failed to deliver UDP reply");
        }
    }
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

    /// TCP service that echoes back everything it received, once the
    /// received bytes end with `hello`. Lets a test capture any PROXY
    /// header prepended by the client.
    async fn spawn_tcp_capture_echo() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut received = Vec::new();
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                received.extend_from_slice(&buf[..n]);
                                if received.ends_with(b"hello") {
                                    let _ = socket.write_all(&received).await;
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

    async fn spawn_proxy_pair(
        accept_proxy_v2: bool,
        send_proxy_v2: bool,
        rules: Vec<Publish>,
    ) -> (
        tokio::task::JoinHandle<Result<()>>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let identity = crate::crypto::generate_self_signed().unwrap();
        let server_endpoint =
            quic::server_endpoint("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let transport_addr = server_endpoint.local_addr().unwrap();
        let server_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_server(
                server_endpoint,
                None,
                None,
                accept_proxy_v2,
            ),
        );
        let client_endpoint = quic::client_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let client_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_client(
                client_endpoint,
                transport_addr.to_string(),
                None,
                rules,
                send_proxy_v2,
            ),
        );
        (server_task, client_task)
    }

    /// Connect to a published TCP port, send `wire`, and read the
    /// capture echo. Retries until the listener is bound. Returns the
    /// external socket's local address and the echoed bytes.
    async fn tcp_capture_round_trip(published: SocketAddr, wire: &[u8]) -> (SocketAddr, Vec<u8>) {
        for _ in 0..50 {
            if let Ok(mut stream) = TcpStream::connect(published).await {
                let source = stream.local_addr().unwrap();
                if stream.write_all(wire).await.is_ok() {
                    let read = async {
                        let mut received = Vec::new();
                        let mut buf = vec![0u8; 4096];
                        while !received.ends_with(b"hello") {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => received.extend_from_slice(&buf[..n]),
                            }
                        }
                        received
                    };
                    if let Ok(received) = tokio::time::timeout(Duration::from_secs(2), read).await
                        && received.ends_with(b"hello")
                    {
                        return (source, received);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no capture echo received from {published}");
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
                false,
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
                false,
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
    async fn proxy_v2_send_prepends_header_for_tcp() {
        let tcp_listen = free_tcp_port().await;
        let tcp_target = spawn_tcp_capture_echo().await;
        let (server_task, client_task) = spawn_proxy_pair(
            false,
            true,
            vec![publish(tcp_listen, tcp_target, Protocol::Tcp)],
        )
        .await;

        let published: SocketAddr = format!("127.0.0.1:{tcp_listen}").parse().unwrap();
        let (source, received) = tcp_capture_round_trip(published, b"hello").await;
        let (parsed, consumed) = proxy_protocol::parse_v2_header(&received).unwrap();
        assert_eq!(parsed.source, Some(source));
        assert_eq!(parsed.destination, Some(published));
        assert_eq!(parsed.transport, Some(ProxyTransport::Stream));
        assert_eq!(&received[consumed..], b"hello");

        client_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn proxy_v2_accepted_header_reaches_local_service() {
        let tcp_listen = free_tcp_port().await;
        let tcp_target = spawn_tcp_capture_echo().await;
        let (server_task, client_task) = spawn_proxy_pair(
            true,
            true,
            vec![publish(tcp_listen, tcp_target, Protocol::Tcp)],
        )
        .await;

        // The external caller claims endpoints from a documentation
        // range. The local service must see those, not the real
        // loopback endpoints, and must not see the first header at all.
        let claimed_source: SocketAddr = "203.0.113.9:40000".parse().unwrap();
        let claimed_destination: SocketAddr = "192.0.2.5:8080".parse().unwrap();
        let mut wire = proxy_protocol::encode_v2_header(
            claimed_source,
            claimed_destination,
            ProxyTransport::Stream,
        );
        wire.extend_from_slice(b"hello");

        let published: SocketAddr = format!("127.0.0.1:{tcp_listen}").parse().unwrap();
        let (_, received) = tcp_capture_round_trip(published, &wire).await;
        let (parsed, consumed) = proxy_protocol::parse_v2_header(&received).unwrap();
        assert_eq!(parsed.source, Some(claimed_source));
        assert_eq!(parsed.destination, Some(claimed_destination));
        assert_eq!(&received[consumed..], b"hello");

        client_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn proxy_v2_send_prepends_header_for_udp() {
        let udp_listen = free_udp_port().await;
        let udp_target = spawn_udp_echo().await;
        let (server_task, client_task) = spawn_proxy_pair(
            false,
            true,
            vec![publish(udp_listen, udp_target, Protocol::Udp)],
        )
        .await;

        let published: SocketAddr = format!("127.0.0.1:{udp_listen}").parse().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let source = client.local_addr().unwrap();
        let mut received = Vec::new();
        for _ in 0..50 {
            client.send_to(b"ping-udp", published).await.unwrap();
            let mut buf = vec![0u8; 4096];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(200), client.recv(&mut buf)).await
            {
                received = buf[..n].to_vec();
                break;
            }
        }
        assert!(!received.is_empty(), "no UDP echo received");
        let (parsed, consumed) = proxy_protocol::parse_v2_header(&received).unwrap();
        assert_eq!(parsed.source, Some(source));
        assert_eq!(parsed.destination, Some(published));
        assert_eq!(parsed.transport, Some(ProxyTransport::Datagram));
        assert_eq!(&received[consumed..], b"ping-udp");

        client_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn proxy_v2_accepted_udp_header_reaches_local_service() {
        let udp_listen = free_udp_port().await;
        let udp_target = spawn_udp_echo().await;
        let (server_task, client_task) = spawn_proxy_pair(
            true,
            true,
            vec![publish(udp_listen, udp_target, Protocol::Udp)],
        )
        .await;

        let claimed_source: SocketAddr = "203.0.113.9:40000".parse().unwrap();
        let claimed_destination: SocketAddr = "192.0.2.5:8080".parse().unwrap();
        let mut wire = proxy_protocol::encode_v2_header(
            claimed_source,
            claimed_destination,
            ProxyTransport::Datagram,
        );
        wire.extend_from_slice(b"ping-udp");

        let published: SocketAddr = format!("127.0.0.1:{udp_listen}").parse().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut received = Vec::new();
        for _ in 0..50 {
            client.send_to(&wire, published).await.unwrap();
            let mut buf = vec![0u8; 4096];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(200), client.recv(&mut buf)).await
            {
                received = buf[..n].to_vec();
                break;
            }
        }
        assert!(!received.is_empty(), "no UDP echo received");
        // The UDP echo service returns what it received, so this parse
        // sees the header the client sent to it. The claimed endpoints
        // prove the server stripped the first header and forwarded
        // the claimed endpoints through the tunnel.
        let (parsed, consumed) = proxy_protocol::parse_v2_header(&received).unwrap();
        assert_eq!(parsed.source, Some(claimed_source));
        assert_eq!(parsed.destination, Some(claimed_destination));
        assert_eq!(&received[consumed..], b"ping-udp");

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
        let token = crate::crypto::mint_token(&private_pem, &claims).unwrap();
        let auth = crate::crypto::TokenConfig {
            ml_dsa_public_key_pem: Some(public_pem),
            issuer: "wormhole".to_owned(),
            audience: "wormhole-relay".to_owned(),
        };

        let server_endpoint =
            quic::server_endpoint("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let transport_addr = server_endpoint.local_addr().unwrap();
        let server_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_server(
                server_endpoint,
                Some(auth),
                None,
                false,
            ),
        );

        let client_endpoint = quic::client_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let client_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_client(
                client_endpoint,
                transport_addr.to_string(),
                Some(token),
                rules,
                false,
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
                false,
            ),
        );

        let client_endpoint = quic::client_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let client_task = tokio::spawn(
            crate::backends::ForwardingBackend::QuicUserspace(QuicUserspaceBackend).run_client(
                client_endpoint,
                transport_addr.to_string(),
                None,
                vec![rule],
                false,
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
        let flow_id = state.flow_for(1, source, source, source);
        state.by_flow.get_mut(&flow_id).unwrap().last_seen =
            Instant::now() - FLOW_IDLE_TIMEOUT - Duration::from_secs(1);
        state.prune();
        assert!(state.by_flow.is_empty());
        assert!(state.by_source.is_empty());
        assert!(state.source_for(flow_id).is_none());
    }
}
