#!/usr/bin/env python3
"""Throughput/latency benchmark for wormhole forwarding.

Drives the real server/client binaries against local sink and echo
services. Compares direct loopback with the tunneled path for TCP bulk
throughput and UDP ping-pong latency. Build first, for example:

    cargo build --release
    python3 benches/benchmark.py --bin target/release/wormhole
"""

import argparse
import os
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time


class Sink:
    """TCP server that drains and counts bytes until EOF."""

    def __init__(self):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        self.total = 0
        self.lock = threading.Lock()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            conn, _ = self.listener.accept()
            threading.Thread(target=self._drain, args=(conn,), daemon=True).start()

    def _drain(self, conn):
        try:
            while True:
                data = conn.recv(1 << 20)
                if not data:
                    break
                with self.lock:
                    self.total += len(data)
        except OSError:
            pass
        finally:
            conn.close()

    def count(self):
        with self.lock:
            return self.total


def start_udp_echo():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    def serve():
        while True:
            try:
                data, addr = sock.recvfrom(65535)
            except OSError:
                return
            sock.sendto(data, addr)

    threading.Thread(target=serve, daemon=True).start()
    return port


def proc_cpu_seconds(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(") ", 1)[1].split()
        ticks = int(fields[11]) + int(fields[12])  # utime + stime
        return ticks / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return 0.0


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def free_tcp_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def measure_tcp_bulk(sink, port, size, chunk, pids=()):
    payload = b"x" * chunk
    start_count = sink.count()
    cpu0 = sum(proc_cpu_seconds(p) for p in pids)
    started = time.perf_counter()

    def send_all():
        with socket.create_connection(("127.0.0.1", port), timeout=30) as conn:
            remaining = size
            while remaining > 0:
                n = min(chunk, remaining)
                conn.sendall(payload[:n])
                remaining -= n
            conn.shutdown(socket.SHUT_WR)

    sender = threading.Thread(target=send_all)
    sender.start()
    deadline = started + 120
    while sink.count() - start_count < size:
        if time.perf_counter() > deadline:
            raise TimeoutError(
                f"only {sink.count() - start_count} of {size} bytes received"
            )
        time.sleep(0.002)
    elapsed = time.perf_counter() - started
    sender.join(timeout=10)
    cpu = sum(proc_cpu_seconds(p) for p in pids) - cpu0
    return elapsed, cpu


def measure_udp_latency(port, count, size=64):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    payload = b"p" * size
    addr = ("127.0.0.1", port)
    for _ in range(50):  # warmup
        sock.sendto(payload, addr)
        sock.recv(65535)
    started = time.perf_counter()
    for _ in range(count):
        sock.sendto(payload, addr)
        sock.recv(65535)
    elapsed = time.perf_counter() - started
    sock.close()
    return elapsed / count * 1e6  # microseconds per round trip


def wait_tcp_listen(port, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", default="target/release/wormhole")
    parser.add_argument("--size-mib", type=int, default=32)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--udp-count", type=int, default=1000)
    args = parser.parse_args()

    if not os.access(args.bin, os.X_OK):
        parser.error(f"binary not found or not executable: {args.bin} (build it first)")
    if "debug" in args.bin:
        print(
            "warning: debug build, numbers will be much slower than release",
            file=sys.stderr,
        )

    sink = Sink()
    udp_echo_port = start_udp_echo()
    size = args.size_mib << 20
    chunk = 1 << 20

    transport_port = free_udp_port()
    tcp_pub = free_tcp_port()
    udp_pub = free_udp_port()

    procs = []
    cert_dir = tempfile.mkdtemp(prefix="wormhole-bench-")
    env = dict(os.environ)
    env["WORMHOLE_CERT_DIR"] = cert_dir
    try:
        # Direct loopback baseline.
        direct = []
        for _ in range(args.runs):
            elapsed, _ = measure_tcp_bulk(sink, sink.port, size, chunk)
            direct.append(size / elapsed)
        direct_lat = measure_udp_latency(udp_echo_port, args.udp_count)

        server = subprocess.Popen(
            [args.bin, "server", "--transport-bind", f"127.0.0.1:{transport_port}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            cwd=cert_dir,
        )
        procs.append(server)
        client = subprocess.Popen(
            [
                args.bin,
                "client",
                "--relay-addr",
                f"127.0.0.1:{transport_port}",
                "--insecure-skip-verify",
                "-p",
                f"{tcp_pub}:127.0.0.1:{sink.port}",
                "-p",
                f"{udp_pub}:127.0.0.1:{udp_echo_port}/udp",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            cwd=cert_dir,
        )
        procs.append(client)
        if not wait_tcp_listen(tcp_pub):
            print("tunnel listener never came up", file=sys.stderr)
            return 1
        time.sleep(0.5)  # let the probe connection drain account

        tunneled = []
        cpus = []
        for _ in range(args.runs):
            elapsed, cpu = measure_tcp_bulk(
                sink, tcp_pub, size, chunk, pids=(server.pid, client.pid)
            )
            tunneled.append(size / elapsed)
            cpus.append(cpu)
        tunneled_lat = measure_udp_latency(udp_pub, args.udp_count)

        mib = 1 << 20
        print(f"TCP bulk ({args.size_mib} MiB per run, median of {args.runs}):")
        print(f"  direct loopback : {statistics.median(direct) / mib:9.1f} MiB/s")
        print(f"  through tunnel  : {statistics.median(tunneled) / mib:9.1f} MiB/s")
        print(
            f"  tunnel CPU      : {statistics.median(cpus):9.2f} s per run (server+client)"
        )
        print(f"UDP ping-pong ({args.udp_count} x 64 B):")
        print(f"  direct loopback : {direct_lat:9.1f} us RTT")
        print(f"  through tunnel  : {tunneled_lat:9.1f} us RTT")
        return 0
    finally:
        for p in procs:
            if p.poll() is None:
                p.send_signal(signal.SIGINT)
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    sys.exit(main())
