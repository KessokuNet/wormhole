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
        .output()
        .expect("failed to run wormhole");
    assert!(
        output.status.success(),
        "wormhole {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn spawn(args: &[String], env_token: Option<&str>) -> ChildGuard {
    let mut command = Command::new(bin());
    command
        .args(args)
        .env_remove("WORMHOLE_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(token) = env_token {
        command.env("WORMHOLE_TOKEN", token);
    }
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
    let unique = format!(
        "wormhole-e2e-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = TempDir(std::env::temp_dir().join(unique));
    std::fs::create_dir_all(&dir.0).unwrap();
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
    let _server = spawn(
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
    );

    // Authorized client requests both rules; only TCP may bind.
    let client = spawn(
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

    // A tokenless client against the same server is rejected and exits.
    let mut bad_client = spawn(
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
