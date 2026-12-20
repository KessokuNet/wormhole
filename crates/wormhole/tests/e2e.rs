//! End-to-end test driving the real `wormhole` binary.
//!
//! Mints a CA, a server certificate, and a client token through the
//! CLI, starts the relay server and a client as separate processes,
//! and pushes traffic through the tunnel. The token authorizes only
//! the TCP rule: the UDP rule the client also requests must stay
//! unbound, and a tokenless client must be rejected outright.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wormhole")
}

fn run_ok(args: &[&str]) -> String {
    let output = Command::new(bin())
        .args(args)
        .env_remove("WORMHOLE_CERT_DIR")
        .env_remove("WORMHOLE_TOKEN")
        .env_remove("WORMHOLE_TOKEN_FILE")
        .output()
        .expect("failed to run wormhole");
    assert!(
        output.status.success(),
        "wormhole {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Spawn with a working directory and cert dir override. Tests
/// that do not pass a cert dir get an empty temp dir as cwd, so
/// the CWD default store never touches the repo root.
fn spawn_in(
    args: &[String],
    env_token: Option<&str>,
    cwd: Option<&std::path::Path>,
    cert_dir: Option<&std::path::Path>,
) -> ChildGuard {
    let mut command = Command::new(bin());
    command
        .args(args)
        .env_remove("WORMHOLE_TOKEN")
        .env_remove("WORMHOLE_TOKEN_FILE");
    if let Some(token) = env_token {
        command.env("WORMHOLE_TOKEN", token);
    }
    match (cwd, cert_dir) {
        (Some(dir), None) => {
            command.current_dir(dir).env_remove("WORMHOLE_CERT_DIR");
        }
        (Some(dir), Some(store)) => {
            command.current_dir(dir);
            command.env("WORMHOLE_CERT_DIR", store);
        }
        (None, Some(store)) => {
            command.env("WORMHOLE_CERT_DIR", store);
        }
        (None, None) => {
            command.env_remove("WORMHOLE_CERT_DIR");
        }
    }
    command.stdout(Stdio::null()).stderr(Stdio::null());
    ChildGuard(command.spawn().expect("failed to spawn wormhole"))
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn spawn_tcp_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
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
/// received bytes end with `hello`.
fn spawn_tcp_capture_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut received = Vec::new();
                let mut buf = vec![0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            received.extend_from_slice(&buf[..n]);
                            if received.ends_with(b"hello") {
                                let _ = stream.write_all(&received);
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

fn spawn_udp_echo() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, source)) = socket.recv_from(&mut buf) {
            let _ = socket.send_to(&buf[..n], source);
        }
    });
    port
}

fn temp_store(label: &str) -> TempDir {
    let unique = format!(
        "wormhole-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = TempDir(std::env::temp_dir().join(unique));
    std::fs::create_dir_all(&dir.0).unwrap();
    dir
}

fn try_tcp_echo(addr: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return false;
    };
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
    if stream.write_all(b"ping-tcp").is_err() {
        return false;
    }
    let mut buf = vec![0u8; 8];
    stream.read_exact(&mut buf).is_ok() && buf == b"ping-tcp"
}

#[test]
fn cli_end_to_end_with_tls_and_token_auth() {
    let dir = temp_store("e2e");
    let path = |name: &str| dir.0.join(name).to_string_lossy().into_owned();

    // Credentials, minted through the CLI under test.
    run_ok(&[
        "key",
        "generate-ca",
        "--cert-out",
        &path("ca.crt"),
        "--key-out",
        &path("ca.key"),
    ]);
    run_ok(&[
        "key",
        "generate",
        "--hostname",
        "127.0.0.1",
        "--ca-cert",
        &path("ca.crt"),
        "--ca-key",
        &path("ca.key"),
        "--cert-out",
        &path("server.crt"),
        "--key-out",
        &path("server.key"),
    ]);
    run_ok(&[
        "token",
        "keygen",
        "--private-out",
        &path("token.key"),
        "--public-out",
        &path("token.pub"),
    ]);

    let transport_port = free_udp_port();
    let tcp_listen = free_tcp_port();
    let udp_listen = free_udp_port();
    let tcp_target = spawn_tcp_echo();
    let udp_target = spawn_udp_echo();

    // The token authorizes only the TCP rule.
    let token = run_ok(&[
        "token",
        "mint",
        "--key",
        &path("token.key"),
        "--subject",
        "e2e",
        "--ttl",
        "1h",
        "--allow",
        &format!("{tcp_listen}:127.0.0.1:{tcp_target}"),
    ]);
    let token = token.trim();
    assert_eq!(token.matches('.').count(), 2, "not a JWT: {token}");

    let relay_addr = format!("127.0.0.1:{transport_port}");
    let _server = spawn_in(
        &[
            "server".to_string(),
            "--transport-bind".to_string(),
            relay_addr.clone(),
            "--tls-cert".to_string(),
            path("server.crt"),
            "--tls-key".to_string(),
            path("server.key"),
            "--token-key".to_string(),
            path("token.pub"),
        ],
        None,
        Some(&dir.0),
        None,
    );

    // Authorized client requests both rules; only TCP may bind.
    let client = spawn_in(
        &[
            "client".to_string(),
            "--relay-addr".to_string(),
            relay_addr.clone(),
            "--tls-ca".to_string(),
            path("ca.crt"),
            "-p".to_string(),
            format!("{tcp_listen}:127.0.0.1:{tcp_target}"),
            "-p".to_string(),
            format!("{udp_listen}:127.0.0.1:{udp_target}/udp"),
        ],
        Some(token),
        Some(&dir.0),
        None,
    );

    let tcp_addr: SocketAddr = format!("127.0.0.1:{tcp_listen}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !try_tcp_echo(tcp_addr) {
        assert!(
            Instant::now() < deadline,
            "authorized TCP rule never forwarded"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // The unauthorized UDP rule was never bound: no reply comes back.
    let udp_addr: SocketAddr = format!("127.0.0.1:{udp_listen}").parse().unwrap();
    let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    probe
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    probe.send_to(b"ping-udp", udp_addr).unwrap();
    let mut buf = vec![0u8; 64];
    assert!(
        !matches!(probe.recv(&mut buf), Ok(n) if n > 0),
        "unauthorized UDP rule must not forward"
    );

    drop(client);
    std::thread::sleep(Duration::from_millis(300));

    // A second client presents its token from a file instead of
    // the environment, as with a secret mount. Its token authorizes
    // a fresh listen port, since the first client's port is held by
    // the server until it notices the disconnect.
    let file_listen = free_tcp_port();
    let file_token = run_ok(&[
        "token",
        "mint",
        "--key",
        &path("token.key"),
        "--subject",
        "e2e-file",
        "--ttl",
        "1h",
        "--allow",
        &format!("{file_listen}:127.0.0.1:{tcp_target}"),
    ]);
    // Not named client.token: that is the cert-store fallback name,
    // and every client here runs in this directory.
    let file_token_path = path("file-client.token");
    std::fs::write(&file_token_path, format!("{}\n", file_token.trim())).unwrap();
    let _file_client = spawn_in(
        &[
            "client".to_string(),
            "--relay-addr".to_string(),
            relay_addr.clone(),
            "--tls-ca".to_string(),
            path("ca.crt"),
            "--token-file".to_string(),
            file_token_path,
            "-p".to_string(),
            format!("{file_listen}:127.0.0.1:{tcp_target}"),
        ],
        None,
        Some(&dir.0),
        None,
    );
    let file_addr: SocketAddr = format!("127.0.0.1:{file_listen}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !try_tcp_echo(file_addr) {
        assert!(
            Instant::now() < deadline,
            "token-file client rule never forwarded"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(_file_client);
    std::thread::sleep(Duration::from_millis(300));

    // The dropped raw-token client's advert is released once the
    // server notices the disconnect. Wait for the port to stop
    // answering so the tokenless check below is not racing it.
    let advert_deadline = Instant::now() + Duration::from_secs(10);
    while try_tcp_echo(tcp_addr) {
        assert!(
            Instant::now() < advert_deadline,
            "dropped client's advert never released"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // A tokenless client against the same server is rejected and exits.
    let mut bad_client = spawn_in(
        &[
            "client".to_string(),
            "--relay-addr".to_string(),
            relay_addr,
            "--tls-ca".to_string(),
            path("ca.crt"),
            "-p".to_string(),
            format!("{tcp_listen}:127.0.0.1:{tcp_target}"),
        ],
        None,
        Some(&dir.0),
        None,
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = bad_client.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "tokenless client was not rejected"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(!status.success(), "tokenless client must exit nonzero");
}

/// Store mode: the server auto-provisions a CA, server certificate,
/// token signing key, and client token in the cert dir on first
/// run. The client reuses the same store with no TLS or token
/// flags. The client is started first on purpose to exercise the
/// explicit-store wait.
#[test]
fn cli_end_to_end_with_cert_store() {
    let store = temp_store("store");
    let transport_port = free_udp_port();
    let tcp_listen = free_tcp_port();
    let tcp_target = spawn_tcp_echo();
    let relay_addr = format!("127.0.0.1:{transport_port}");

    let _client = spawn_in(
        &[
            "client".to_string(),
            "--relay-addr".to_string(),
            relay_addr.clone(),
            "-p".to_string(),
            format!("{tcp_listen}:127.0.0.1:{tcp_target}"),
        ],
        None,
        Some(&store.0),
        Some(&store.0),
    );
    let _server = spawn_in(
        &[
            "server".to_string(),
            "--transport-bind".to_string(),
            relay_addr,
        ],
        None,
        Some(&store.0),
        Some(&store.0),
    );

    // The server writes the store asynchronously after spawn.
    let store_deadline = Instant::now() + Duration::from_secs(15);
    for name in [
        "ca.crt",
        "ca.key",
        "wormhole.crt",
        "wormhole.key",
        "token.key",
        "token.pub",
        "client.token",
    ] {
        while !store.0.join(name).is_file() {
            assert!(
                Instant::now() < store_deadline,
                "cert store file {name} was not written"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let token = std::fs::read_to_string(store.0.join("client.token")).unwrap();
    assert_eq!(token.trim().matches('.').count(), 2, "not a JWT");

    let tcp_addr: SocketAddr = format!("127.0.0.1:{tcp_listen}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !try_tcp_echo(tcp_addr) {
        assert!(
            Instant::now() < deadline,
            "cert store tunnel never forwarded"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn cli_proxy_v2_end_to_end() {
    use wormhole_core::proxy_protocol::{Transport, encode_v2_header, parse_v2_header};

    let proxy_store = temp_store("proxyv2");
    let transport_port = free_udp_port();
    let tcp_listen = free_tcp_port();
    let tcp_target = spawn_tcp_capture_echo();
    let relay_addr = format!("127.0.0.1:{transport_port}");

    // Both sides share the explicit cert store: the server
    // provisions it and enables token auth, and the client waits
    // for the store token and CA instead of starting tokenless.
    let _server = spawn_in(
        &[
            "server".to_string(),
            "--transport-bind".to_string(),
            relay_addr.clone(),
            "--accept-proxy-v2".to_string(),
        ],
        None,
        Some(&proxy_store.0),
        Some(&proxy_store.0),
    );
    let _client = spawn_in(
        &[
            "client".to_string(),
            "--relay-addr".to_string(),
            relay_addr,
            "--send-proxy-v2".to_string(),
            "-p".to_string(),
            format!("{tcp_listen}:127.0.0.1:{tcp_target}"),
        ],
        None,
        Some(&proxy_store.0),
        Some(&proxy_store.0),
    );

    // The caller claims endpoints from a documentation range. The
    // local service must receive a fresh PROXY v2 header naming the
    // claimed endpoints, ahead of the payload.
    let claimed_source: SocketAddr = "203.0.113.9:40000".parse().unwrap();
    let claimed_destination: SocketAddr = "192.0.2.5:8080".parse().unwrap();
    let mut wire = encode_v2_header(claimed_source, claimed_destination, Transport::Stream);
    wire.extend_from_slice(b"hello");

    let published: SocketAddr = format!("127.0.0.1:{tcp_listen}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut received = Vec::new();
    while received.is_empty() {
        assert!(
            Instant::now() < deadline,
            "PROXY v2 header never reached the local service"
        );
        if let Ok(mut stream) = TcpStream::connect(published) {
            stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
            if stream.write_all(&wire).is_ok() {
                let mut buf = vec![0u8; 4096];
                while !received.ends_with(b"hello") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                }
                if !received.ends_with(b"hello") {
                    received.clear();
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let (parsed, consumed) = parse_v2_header(&received).unwrap();
    assert_eq!(parsed.source, Some(claimed_source));
    assert_eq!(parsed.destination, Some(claimed_destination));
    assert_eq!(&received[consumed..], b"hello");
}
