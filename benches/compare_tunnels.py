#!/usr/bin/env python3
"""Benchmark wormhole vs chisel vs frp (tcp + quic) tunnels, ideal and lossy.

Topology: with impairment, the client (and the backend services it
serves) run inside a network namespace `whbench-b` behind an impaired
veth pair; the relay and the load generator stay on the host. `tc
netem` on the client's veth end therefore impairs tunnel traffic only,
never load-generator or control traffic. With zero impairment
everything runs on plain host loopback.

Services (TCP sink, TCP echo, UDP echo) run inside the client
namespace for impaired profiles, on host loopback otherwise. The load
generator always runs on the host and dials the relay's published
ports over loopback.

Output: CSV, one row per tool x profile x metric. See --help.

    cargo build --release
    python3 benches/compare_tunnels.py --out benches/results.csv
"""

import argparse
import csv
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

CSV_FIELDS = [
    "tool",
    "version",
    "profile",
    "metric",
    "unit",
    "median",
    "best",
    "worst",
    "samples",
    "delay_ms",
    "loss_pct",
    "rate_kbit",
    "payload_bytes",
    "runs",
    "status",
    "detail",
    "date",
    "host",
    "kernel",
]

NS = "whbench-b"  # client + services namespace
HOST_IP = "10.99.0.1"  # host end of the veth pair (relay binds here)
NS_IP = "10.99.0.2"  # namespace end (client dials HOST_IP)


# ---------------------------------------------------------------- services
# These run either on the host or inside NS via `ip netns exec python3 -c`.
# SERVICE_CODE is shared: it binds all three services, writes their ports
# to a JSON file, then serves forever. The parent integrates counts over
# the control socket-free channel: the sink count is queried by re-reading
# a counter file the service updates. Simpler and robust across namespaces:
# the service writes ports+pid to $READY, and the sink total is appended
# to $COUNT on every drain batch. The parent sums the file deltas.

SERVICE_CODE = r"""
import json, os, socket, sys, threading

ready_path, count_path = sys.argv[1], sys.argv[2]
lock = threading.Lock()
total = 0

def bump(n):
    global total
    with lock:
        total += n
    with open(count_path, "a") as f:
        f.write(str(n) + "\n")

def serve_sink(port_holder):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0)); s.listen(64)
    port_holder["sink"] = s.getsockname()[1]
    def loop():
        while True:
            try:
                conn, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=drain, args=(conn,), daemon=True).start()
    def drain(conn):
        try:
            while True:
                d = conn.recv(1 << 20)
                if not d:
                    break
                bump(len(d))
        except OSError:
            pass
        finally:
            conn.close()
    threading.Thread(target=loop, daemon=True).start()

def serve_echo(port_holder):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0)); s.listen(64)
    port_holder["echo"] = s.getsockname()[1]
    def loop():
        while True:
            try:
                conn, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=echo, args=(conn,), daemon=True).start()
    def echo(conn):
        try:
            while True:
                d = conn.recv(65535)
                if not d:
                    break
                conn.sendall(d)
        except OSError:
            pass
        finally:
            conn.close()
    threading.Thread(target=loop, daemon=True).start()

def serve_udp(port_holder):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port_holder["udp"] = s.getsockname()[1]
    def loop():
        while True:
            try:
                d, addr = s.recvfrom(65535)
            except OSError:
                return
            try:
                s.sendto(d, addr)
            except OSError:
                pass
    threading.Thread(target=loop, daemon=True).start()

holder = {}
serve_sink(holder); serve_echo(holder); serve_udp(holder)
open(ready_path, "w").write(json.dumps(
    {"pid": os.getpid(), "sink": holder["sink"],
     "echo": holder["echo"], "udp": holder["udp"]}))
threading.Event().wait()
"""


class Services:
    """Backend services, optionally inside the client namespace."""

    def __init__(self, use_ns, tmpdir):
        self.use_ns = use_ns
        self.count_path = os.path.join(tmpdir, "sink.count")
        self.ready_path = os.path.join(tmpdir, "services.json")
        open(self.count_path, "w").close()
        self.proc = None
        self.ports = {}

    def start(self, timeout=15):
        cmd = ["python3", "-c", SERVICE_CODE, self.ready_path, self.count_path]
        if self.use_ns:
            cmd = ["sudo", "-n", "ip", "netns", "exec", NS] + cmd
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.time() + timeout
        while time.time() < deadline:
            if os.path.exists(self.ready_path):
                import json

                try:
                    with open(self.ready_path) as f:
                        self.ports = json.load(f)
                except (json.JSONDecodeError, OSError):
                    # Writer may be mid-write; retry until it settles.
                    time.sleep(0.05)
                    continue
                return
            if self.proc.poll() is not None:
                break
            time.sleep(0.05)
        raise RuntimeError("backend services never became ready")

    def count(self):
        try:
            total = 0
            with open(self.count_path) as f:
                for line in f:
                    line = line.strip()
                    if line:
                        total += int(line)
            return total
        except (OSError, ValueError):
            return 0

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


# ------------------------------------------------------------------ helpers


def proc_cpu_seconds(pid):
    """Total CPU seconds for pid and all its descendants (sudo wrappers)."""
    children = {}
    try:
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            try:
                with open(f"/proc/{name}/stat") as f:
                    fields = f.read().rsplit(") ", 1)[1].split()
                children.setdefault(int(fields[1]), []).append(int(name))
            except (OSError, ValueError, IndexError):
                continue
    except OSError:
        return 0.0

    def total(p):
        own = 0.0
        try:
            with open(f"/proc/{p}/stat") as f:
                fields = f.read().rsplit(") ", 1)[1].split()
            own = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
        except (OSError, ValueError, IndexError):
            pass
        return own + sum(total(c) for c in children.get(p, []))

    return total(int(pid))


def free_tcp_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_tcp_listen(port, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def sudo(args, check=True, timeout=60):
    r = subprocess.run(
        ["sudo", "-n"] + args, capture_output=True, text=True, timeout=timeout
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"sudo {' '.join(args)} failed: {r.stderr.strip()}")
    return r


def version_of(path):
    if not path:
        return ""
    try:
        r = subprocess.run(
            [path, "--version"], capture_output=True, text=True, timeout=10
        )
        m = re.search(r"(\d+\.\d+\.\d+)", r.stdout + r.stderr)
        if m:
            return "v" + m.group(1)
        out = (r.stdout + r.stderr).strip()
        return out.splitlines()[0][:40] if out else ""
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"unavailable ({e})"


# --------------------------------------------------------------- impairment


def setup_netns():
    cleanup_netns()
    sudo(["ip", "netns", "add", NS])
    sudo(["ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1"])
    sudo(["ip", "link", "set", "veth1", "netns", NS])
    sudo(["ip", "addr", "add", f"{HOST_IP}/30", "dev", "veth0"])
    sudo(["ip", "link", "set", "veth0", "up"])
    sudo(["ip", "netns", "exec", NS, "ip", "link", "set", "lo", "up"])
    sudo(["ip", "netns", "exec", NS, "ip", "link", "set", "veth1", "up"])
    sudo(
        ["ip", "netns", "exec", NS, "ip", "addr", "add", f"{NS_IP}/30", "dev", "veth1"]
    )


def cleanup_netns():
    sudo(["ip", "netns", "del", NS], check=False)
    sudo(["ip", "link", "del", "veth0"], check=False)


def apply_netem(profile):
    # tc qdiscs act on egress only, so impair both veth ends: veth1 (NS
    # egress, client->relay) and veth0 (host egress, relay->client).
    # Each direction gets `delay_ms` one-way delay and the `rate_kbit`
    # cap independently, so RTT ~= 2 x delay_ms and bulk throughput is
    # bounded by rate_kbit in the data direction.
    for ns, dev in ((NS, "veth1"), (None, "veth0")):
        base = (["ip", "netns", "exec", ns] if ns else []) + [
            "tc",
            "qdisc",
            "del",
            "dev",
            dev,
            "root",
        ]
        sudo(base, check=False)
        cmd = (["ip", "netns", "exec", ns] if ns else []) + [
            "tc",
            "qdisc",
            "add",
            "dev",
            dev,
            "root",
            "netem",
        ]
        if profile["delay_ms"] > 0:
            cmd += ["delay", f"{profile['delay_ms']}ms"]
        if profile["loss_pct"] > 0:
            cmd += ["loss", f"{profile['loss_pct']}%"]
        if profile["rate_kbit"] > 0:
            cmd += ["rate", f"{profile['rate_kbit']}kbit"]
        sudo(cmd)


def clear_netem():
    sudo(
        ["ip", "netns", "exec", NS, "tc", "qdisc", "del", "dev", "veth1", "root"],
        check=False,
    )
    sudo(["tc", "qdisc", "del", "dev", "veth0", "root"], check=False)


# -------------------------------------------------------------- measurement


def measure_tcp_bulk(services, port, size, chunk=1 << 20, pids=(), timeout_s=240):
    """Send `size` bytes to the sink through `port`; return (elapsed, cpu)."""
    payload = b"x" * chunk
    start_count = services.count()
    cpu0 = sum(proc_cpu_seconds(p) for p in pids)
    started = time.perf_counter()
    errors = []

    def send_all():
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=30) as conn:
                remaining = size
                while remaining > 0:
                    n = min(chunk, remaining)
                    conn.sendall(payload[:n])
                    remaining -= n
                conn.shutdown(socket.SHUT_WR)
        except OSError as e:
            errors.append(str(e))

    sender = threading.Thread(target=send_all)
    sender.start()
    deadline = started + timeout_s
    while services.count() - start_count < size:
        if time.perf_counter() > deadline:
            raise TimeoutError(
                f"only {services.count() - start_count} of {size} bytes; "
                f"errors={errors}"
            )
        if errors and not sender.is_alive():
            raise RuntimeError(f"sender failed: {errors[0]}")
        time.sleep(0.002)
    elapsed = time.perf_counter() - started
    sender.join(timeout=10)
    cpu = sum(proc_cpu_seconds(p) for p in pids) - cpu0
    return elapsed, cpu


def measure_tcp_bulk_parallel(
    services, port, total_size, streams=4, chunk=1 << 20, timeout_s=240
):
    """`streams` concurrent bulk sends of total_size/streams each.

    Completion is judged on the global sink counter (total_size bytes),
    not per-stream deltas, which would finish early.
    """
    per = total_size // streams
    payload = b"x" * chunk
    errors = []
    lock = threading.Lock()
    start_count = services.count()

    def send_all():
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=30) as conn:
                remaining = per
                while remaining > 0:
                    n = min(chunk, remaining)
                    conn.sendall(payload[:n])
                    remaining -= n
                conn.shutdown(socket.SHUT_WR)
        except OSError as e:
            with lock:
                errors.append(str(e))

    threads = [threading.Thread(target=send_all) for _ in range(streams)]
    started = time.perf_counter()
    for th in threads:
        th.start()
    deadline = started + timeout_s
    while services.count() - start_count < streams * per:
        if time.perf_counter() > deadline:
            raise TimeoutError(
                f"parallel bulk: only {services.count() - start_count} of "
                f"{streams * per} bytes; errors={errors}"
            )
        if errors and not any(th.is_alive() for th in threads):
            raise RuntimeError(f"parallel sender failed: {errors[0]}")
        time.sleep(0.002)
    wall = time.perf_counter() - started
    for th in threads:
        th.join(timeout=10)
    return total_size / wall * 8 / 1e6  # Mbps


def measure_tcp_request_latency(port, count, size=4, conn_reuse=False, timeout=20):
    """Median per-request latency in us (connect-level if not reusing)."""
    samples = []
    payload = b"p" * size
    sock = None
    if conn_reuse:
        sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)

    def one_request():
        if conn_reuse:
            c = sock
        else:
            c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        try:
            started = time.perf_counter()
            c.sendall(payload)
            data = b""
            while len(data) < size:
                part = c.recv(size - len(data))
                if not part:
                    raise RuntimeError("peer closed connection")
                data += part
            return time.perf_counter() - started
        finally:
            if not conn_reuse:
                c.close()

    try:
        for _ in range(10):  # warmup
            one_request()
        for _ in range(count):
            samples.append(one_request())
    finally:
        if sock is not None:
            sock.close()
    return statistics.median(samples) * 1e6


def measure_udp_latency(port, count, size=64, attempts=5):
    """Median UDP ping-pong RTT in us, tolerating loss via per-ping retries.

    Retried pings are excluded from samples, so one dropped datagram
    under netem loss does not abort the run.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    payload = b"p" * size
    addr = ("127.0.0.1", port)
    samples = []
    done = 0
    guard = 0
    while done < count and guard < count * attempts + 100:
        guard += 1
        started = time.perf_counter()
        sock.sendto(payload, addr)
        try:
            sock.recv(65535)
        except (TimeoutError, socket.timeout):
            continue
        samples.append(time.perf_counter() - started)
        done += 1
    sock.close()
    if not samples:
        raise RuntimeError("no UDP replies received")
    return statistics.median(samples) * 1e6


# ------------------------------------------------------------------ tunnels


class Tunnel:
    """A running relay+client pair. In namespaces mode the client runs
    inside NS and dials the relay at HOST_IP; otherwise loopback."""

    def __init__(self, tool, paths, ports, use_ns, tmpdir):
        self.tool = tool
        self.paths = paths
        self.ports = ports
        self.use_ns = use_ns
        self.tmpdir = tmpdir
        self.procs = []  # (Popen, pgid) pairs; pgid may be None
        self.log_files = []

    def _popen(self, argv, in_ns, logname, cwd=None, env=None):
        log = open(os.path.join(self.tmpdir, logname), "wb")
        self.log_files.append(log)
        cmd = argv
        pgid = None
        if in_ns:
            # sudo strips the environment, so pass benchmark knobs
            # explicitly via env(1) inside the namespace.
            prefix = ["env"] + [f"{k}={v}" for k, v in (env or {}).items()]
            cmd = ["sudo", "-n", "ip", "netns", "exec", NS] + prefix + argv
        p = subprocess.Popen(
            cmd,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            cwd=cwd,
            env=env,
            start_new_session=True,
        )
        try:
            pgid = os.getpgid(p.pid)
        except (ProcessLookupError, PermissionError):
            pgid = None
        self.procs.append((p, pgid))
        return p

    def pids(self):
        return [p.pid for p, _ in self.procs]

    def stop(self):
        for p, pgid in self.procs:
            if p.poll() is None:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    try:
                        p.send_signal(signal.SIGTERM)
                    except ProcessLookupError:
                        pass
        for p, _ in self.procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)
        for f in self.log_files:
            try:
                f.close()
            except OSError:
                pass

    def logs(self):
        out = []
        for name in sorted(os.listdir(self.tmpdir)):
            if name.endswith(".log"):
                try:
                    with open(os.path.join(self.tmpdir, name), errors="replace") as f:
                        out.append(f"--- {name} ---\n{f.read()[-2000:]}")
                except OSError:
                    pass
        return "\n".join(out)

    def start(self):
        fn = {
            "wormhole": self._wormhole,
            "chisel": self._chisel,
            "frp": lambda: self._frp(quic=False),
            "frp-quic": lambda: self._frp(quic=True),
        }[self.tool]
        fn()

    def _wormhole(self):
        p = self.ports
        binpath = self.paths["wormhole"]
        cert_dir = os.path.join(self.tmpdir, "certs")
        os.makedirs(cert_dir, exist_ok=True)
        relay = HOST_IP if self.use_ns else "127.0.0.1"
        ab_env = {}
        for key in ("WORMHOLE_CC", "WORMHOLE_STREAM_WINDOW", "WORMHOLE_RECV_WINDOW",
                    "WORMHOLE_SEND_WINDOW", "WORMHOLE_INITIAL_MTU", "WORMHOLE_SHARDS"):
            if key in os.environ:
                ab_env[key] = os.environ[key]
        gen = subprocess.run(
            [
                binpath,
                "key",
                "generate",
                "--hostname",
                relay,
                "--cert-out",
                os.path.join(cert_dir, "wormhole.crt"),
                "--key-out",
                os.path.join(cert_dir, "wormhole.key"),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if gen.returncode != 0:
            raise RuntimeError(f"wormhole key generate: {gen.stderr.strip()}")
        self._popen(
            [
                binpath,
                "server",
                "--transport-bind",
                f"{relay}:{p['transport']}",
                "--tls-cert",
                os.path.join(cert_dir, "wormhole.crt"),
                "--tls-key",
                os.path.join(cert_dir, "wormhole.key"),
                "--default-listen-ip",
                "0.0.0.0",
            ],
            in_ns=False,
            logname="wormhole-server.log",
            cwd=cert_dir,
            env=ab_env,
        )
        self._popen(
            [
                binpath,
                "client",
                "--relay-addr",
                f"{relay}:{p['transport']}",
                "--tls-ca",
                os.path.join(cert_dir, "wormhole.crt"),
                "-p",
                f"{p['tcp_pub']}:127.0.0.1:{p['sink_port']}",
                "-p",
                f"{p['echo_pub']}:127.0.0.1:{p['echo_port']}",
                "-p",
                f"{p['udp_pub']}:127.0.0.1:{p['udp_port']}/udp",
            ],
            in_ns=self.use_ns,
            logname="wormhole-client.log",
            cwd=cert_dir,
            env=ab_env,
        )

    def _chisel(self):
        p = self.ports
        binpath = self.paths["chisel"]
        host = HOST_IP if self.use_ns else "127.0.0.1"
        server = self._popen(
            [
                binpath,
                "server",
                "--host",
                host,
                "--port",
                str(p["transport"]),
                "--reverse",
            ],
            in_ns=False,
            logname="chisel-server.log",
        )
        fingerprint = self._read_fingerprint(server, timeout=15)
        argv = [binpath, "client"]
        if fingerprint:
            argv += ["--fingerprint", fingerprint]
        argv += [
            f"http://{host}:{p['transport']}",
            f"R:{p['tcp_pub']}:127.0.0.1:{p['sink_port']}",
            f"R:{p['echo_pub']}:127.0.0.1:{p['echo_port']}",
            f"R:{p['udp_pub']}:127.0.0.1:{p['udp_port']}/udp",
        ]
        self._popen(argv, in_ns=self.use_ns, logname="chisel-client.log")

    def _read_fingerprint(self, proc, timeout=15):
        path = os.path.join(self.tmpdir, "chisel-server.log")
        pat = re.compile(r"[Ff]ingerprint\s+(\S+)")
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with open(path, errors="replace") as f:
                    m = pat.search(f.read())
                if m:
                    return m.group(1)
            except OSError:
                pass
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        return None

    def _frp(self, quic=False):
        p = self.ports
        host = HOST_IP if self.use_ns else "127.0.0.1"
        frps_toml = os.path.join(self.tmpdir, "frps.toml")
        frpc_toml = os.path.join(self.tmpdir, "frpc.toml")
        with open(frps_toml, "w") as f:
            f.write('bindAddr = "0.0.0.0"\n')
            f.write(f"bindPort = {p['transport']}\n")
            if quic:
                f.write(f"quicBindPort = {p['transport_quic']}\n")
        with open(frpc_toml, "w") as f:
            f.write(f'serverAddr = "{host}"\n')
            server_port = p["transport_quic"] if quic else p["transport"]
            f.write(f"serverPort = {server_port}\n")
            f.write("loginFailExit = false\n")
            if quic:
                f.write('transport.protocol = "quic"\n')
                f.write("transport.tls.enable = true\n")
            f.write("\n")
            for name, pub, local, proto in (
                ("bench-tcp", p["tcp_pub"], p["sink_port"], "tcp"),
                ("bench-echo", p["echo_pub"], p["echo_port"], "tcp"),
                ("bench-udp", p["udp_pub"], p["udp_port"], "udp"),
            ):
                f.write("[[proxies]]\n")
                f.write(f'name = "{name}"\ntype = "{proto}"\n')
                f.write('localIP = "127.0.0.1"\n')
                f.write(f"localPort = {local}\nremotePort = {pub}\n\n")
        self._popen(
            [self.paths["frps"], "-c", frps_toml], in_ns=False, logname="frp-server.log"
        )
        # frpc exits on login failure by default; give frps a moment to bind
        # (skipped in namespaces, where the port lives on HOST_IP).
        if not self.use_ns:
            wait_tcp_listen(p["transport"], timeout=15)
        self._popen(
            [self.paths["frpc"], "-c", frpc_toml],
            in_ns=self.use_ns,
            logname="frp-client.log",
        )

    def wait_ready(self, timeout=45):
        if not wait_tcp_listen(self.ports["tcp_pub"], timeout=timeout):
            return False
        if not wait_tcp_listen(self.ports["echo_pub"], timeout=timeout):
            return False
        time.sleep(0.5)  # let probe connections finish writing to sink count
        return True


PROFILES = [
    {"name": "ideal", "delay_ms": 0, "loss_pct": 0, "rate_kbit": 0},
    {"name": "wan-5ms-1pct", "delay_ms": 5, "loss_pct": 1, "rate_kbit": 0},
    {"name": "wan-25ms-1pct", "delay_ms": 25, "loss_pct": 1, "rate_kbit": 0},
    {"name": "wan-30ms-1pct", "delay_ms": 30, "loss_pct": 1, "rate_kbit": 0},
    {"name": "wan-50ms-2pct-20mbit", "delay_ms": 50, "loss_pct": 2, "rate_kbit": 20000},
    {"name": "wan-100ms-1pct", "delay_ms": 100, "loss_pct": 1, "rate_kbit": 0},
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wormhole", default="target/release/wormhole")
    parser.add_argument("--chisel", default="chisel")
    parser.add_argument("--frps", default="/tmp/frp-bench/frps")
    parser.add_argument("--frpc", default="/tmp/frp-bench/frpc")
    parser.add_argument("--tools", default="wormhole,chisel,frp,frp-quic")
    parser.add_argument(
        "--profiles", default="ideal,wan-30ms-1pct,wan-50ms-2pct-20mbit"
    )
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--size-mib", type=int, default=32)
    parser.add_argument("--par-size-mib", type=int, default=8)
    parser.add_argument("--udp-count", type=int, default=200)
    parser.add_argument("--req-count", type=int, default=100)
    parser.add_argument("--out", required=True)
    parser.add_argument("--append", action="store_true")
    parser.add_argument("--keep-netns", action="store_true")
    args = parser.parse_args()

    tools = [t.strip() for t in args.tools.split(",") if t.strip()]
    want = [p.strip() for p in args.profiles.split(",") if p.strip()]
    profiles = [p for p in PROFILES if p["name"] in want]
    if not profiles:
        parser.error(f"unknown profiles: {want}")

    def abspath_or_which(v):
        if os.sep in v:
            return os.path.abspath(v)
        return shutil.which(v) or os.path.abspath(v)

    paths = {
        "wormhole": abspath_or_which(args.wormhole),
        "chisel": abspath_or_which(args.chisel),
        "frps": os.path.abspath(args.frps),
        "frpc": os.path.abspath(args.frpc),
    }
    for tool in tools:
        if tool == "wormhole" and not os.access(paths["wormhole"], os.X_OK):
            parser.error(f"wormhole binary not executable: {paths['wormhole']}")
        if tool == "chisel" and not os.access(paths["chisel"], os.X_OK):
            parser.error(f"chisel binary not executable: {paths['chisel']}")
        if tool in ("frp", "frp-quic") and not (
            os.access(paths["frps"], os.X_OK) and os.access(paths["frpc"], os.X_OK)
        ):
            parser.error(f"frps/frpc not executable under {args.frps!r}")

    versions = {
        "wormhole": version_of(paths["wormhole"]),
        "chisel": version_of(paths["chisel"]),
        "frp": version_of(paths["frps"]),
        "frp-quic": version_of(paths["frps"]),
    }
    print(f"versions: {versions}", file=sys.stderr)

    impaired = any(p["delay_ms"] or p["loss_pct"] or p["rate_kbit"] for p in profiles)
    netns_ok = False
    if impaired:
        try:
            setup_netns()
            sudo(["ip", "netns", "exec", NS, "ping", "-c", "1", "-W", "2", HOST_IP])
            netns_ok = True
        except Exception as e:  # noqa: BLE001
            print(
                f"netns setup failed ({e}); impaired profiles will "
                f"run unimpaired and be marked as such",
                file=sys.stderr,
            )

    size = args.size_mib << 20
    par_size = args.par_size_mib << 20

    mode = "a" if args.append else "w"
    out_f = open(args.out, mode, newline="")
    writer = csv.DictWriter(out_f, fieldnames=CSV_FIELDS)
    if not args.append:
        writer.writeheader()
        out_f.flush()

    def emit(row):
        base = {f: "" for f in CSV_FIELDS}
        base.update(
            {
                "status": "ok",
                "runs": "",
                "date": time.strftime("%Y-%m-%d"),
                "host": socket.gethostname(),
                "kernel": os.uname().release,
            }
        )
        base.update(row)
        writer.writerow(base)
        out_f.flush()

    try:
        for profile in profiles:
            is_impaired = bool(
                profile["delay_ms"] or profile["loss_pct"] or profile["rate_kbit"]
            )
            use_ns = is_impaired and netns_ok
            if use_ns:
                apply_netem(profile)
            profile_label = profile["name"]
            if is_impaired and not netns_ok:
                profile_label += "-UNIMPAIRED(no-netns)"
            print(
                f"\n=== {profile_label} delay={profile['delay_ms']}ms "
                f"loss={profile['loss_pct']}% "
                f"rate={profile['rate_kbit'] or 'unlimited'} "
                f"ns={use_ns} ===",
                file=sys.stderr,
            )

            for tool in tools:
                tmpdir = tempfile.mkdtemp(prefix=f"bench-{tool}-")
                svc_dir = tempfile.mkdtemp(prefix="bench-svc-")
                services = Services(use_ns, svc_dir)
                ports = {
                    "tcp_pub": free_tcp_port(),
                    "echo_pub": free_tcp_port(),
                    "udp_pub": free_udp_port(),
                    "transport": free_udp_port()
                    if tool == "wormhole"
                    else free_tcp_port(),
                    "transport_quic": free_udp_port(),
                }
                tunnel = Tunnel(tool, paths, ports, use_ns, tmpdir)
                print(f"-- {tool} --", file=sys.stderr)
                error = ""
                try:
                    services.start()
                    ports.update(
                        {
                            "sink_port": services.ports["sink"],
                            "echo_port": services.ports["echo"],
                            "udp_port": services.ports["udp"],
                        }
                    )
                    tunnel.start()
                    if not tunnel.wait_ready(timeout=45):
                        error = "listener never came up"
                    else:
                        base = {
                            "tool": tool,
                            "version": versions[tool],
                            "profile": profile_label,
                            "delay_ms": profile["delay_ms"],
                            "loss_pct": profile["loss_pct"],
                            "rate_kbit": profile["rate_kbit"],
                        }

                        def row(metric, unit, values, payload=""):
                            emit(
                                {
                                    **base,
                                    "metric": metric,
                                    "unit": unit,
                                    "median": f"{statistics.median(values):.3f}",
                                    "best": f"{max(values):.3f}",
                                    "worst": f"{min(values):.3f}",
                                    "samples": ";".join(f"{v:.3f}" for v in values),
                                    "payload_bytes": payload,
                                    "runs": len(values),
                                }
                            )

                        rates, cpus = [], []
                        for _ in range(args.runs):
                            elapsed, cpu = measure_tcp_bulk(
                                services, ports["tcp_pub"], size, pids=tunnel.pids()
                            )
                            rates.append(size / elapsed)
                            cpus.append(cpu)
                        row(
                            "tcp_bulk_mbps",
                            "Mbps",
                            [r * 8 / 1e6 for r in rates],
                            payload=size,
                        )
                        row("tunnel_cpu_s", "s", cpus, payload=size)

                        row(
                            "tcp_request_newconn_us",
                            "us",
                            [
                                measure_tcp_request_latency(
                                    ports["echo_pub"], args.req_count
                                )
                            ],
                        )
                        row(
                            "tcp_request_reuse_us",
                            "us",
                            [
                                measure_tcp_request_latency(
                                    ports["echo_pub"], args.req_count, conn_reuse=True
                                )
                            ],
                        )
                        row(
                            "udp_pingpong_us",
                            "us",
                            [measure_udp_latency(ports["udp_pub"], args.udp_count)],
                        )

                        par_vals = [
                            measure_tcp_bulk_parallel(
                                services, ports["tcp_pub"], par_size
                            )
                            for _ in range(args.runs)
                        ]
                        row(
                            "tcp_bulk_parallel4_mbps",
                            "Mbps",
                            par_vals,
                            payload=par_size,
                        )
                except Exception as e:  # noqa: BLE001
                    error = f"{type(e).__name__}: {e}"
                finally:
                    if error:
                        print(f"  FAILED: {error}", file=sys.stderr)
                        tail = tunnel.logs()
                        if tail:
                            print(tail[-3000:], file=sys.stderr)
                        emit(
                            {
                                "tool": tool,
                                "version": versions[tool],
                                "profile": profile_label,
                                "metric": "error",
                                "delay_ms": profile["delay_ms"],
                                "loss_pct": profile["loss_pct"],
                                "rate_kbit": profile["rate_kbit"],
                                "status": "error",
                                "detail": error[:500],
                            }
                        )
                    tunnel.stop()
                    services.stop()
                    shutil.rmtree(tmpdir, ignore_errors=True)
                    shutil.rmtree(svc_dir, ignore_errors=True)
            if use_ns:
                clear_netem()
    finally:
        out_f.close()
        if netns_ok and not args.keep_netns:
            cleanup_netns()

    print(f"wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
