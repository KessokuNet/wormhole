#!/usr/bin/env python3
"""WAN-shape benchmark for wormhole: loopback plus tc netem impairment.

Applies delay + loss + rate limiting to the loopback device with
`tc netem`, then runs the same TCP bulk / request / UDP ping-pong
measurements as compare_chisel.py against a wormhole server+client
pair. This is the shape that matters for the real deployment
(client behind NAT to a bastion relay over the public internet),
where congestion control choice dominates.

Requires sudo (passwordless on the dev host) for tc. The qdisc is
always removed on exit. Run:

    cargo build --release
    python3 benches/wan_bench.py --bin target/release/wormhole

Compare across congestion controllers by setting the controller
via the WORMHOLE_CC environment variable on the wormhole binary
(`cubic` or `bbr`), which wormhole honours through its transport
config when built with that support compiled in.
"""

import argparse
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from benchmark import (  # noqa: E402
    Sink,
    free_tcp_port,
    free_udp_port,
    measure_tcp_bulk,
    measure_udp_latency,
    proc_cpu_seconds,
    start_udp_echo,
    wait_tcp_listen,
)
from compare_chisel import TcpEcho, measure_tcp_request_latency  # noqa: E402


def measure_udp_latency_retry(port, count, size=64, attempts=5):
    """Ping-pong with per-ping retries, for lossy paths.

    benchmark.measure_udp_latency assumes a reliable loopback; under
    netem loss a single dropped datagram would abort the whole run.
    Retried pings are excluded from the sample set.
    """
    import socket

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


def tc(args, timeout=30):
    return subprocess.run(
        ["sudo", "tc"] + args, capture_output=True, text=True, timeout=timeout
    )


def apply_impairment(delay_ms, loss_pct, rate_kbit):
    tc(["qdisc", "del", "dev", "lo", "root"])
    cmd = ["qdisc", "add", "dev", "lo", "root", "netem"]
    if delay_ms > 0:
        cmd += ["delay", f"{delay_ms}ms"]
    if loss_pct > 0:
        cmd += ["loss", f"{loss_pct}%"]
    if rate_kbit > 0:
        cmd += ["rate", f"{rate_kbit}kbit"]
    result = tc(cmd)
    if result.returncode != 0:
        raise RuntimeError(f"tc failed: {result.stderr.strip()}")


def clear_impairment():
    tc(["qdisc", "del", "dev", "lo", "root"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", default="target/release/wormhole")
    parser.add_argument(
        "--delay-ms",
        type=float,
        default=30.0,
        help="one-way netem delay in ms (60 ms RTT at default)",
    )
    parser.add_argument(
        "--loss-pct", type=float, default=1.0, help="netem loss percentage"
    )
    parser.add_argument(
        "--rate-kbit", type=int, default=0, help="rate limit in kbit/s, 0 = unlimited"
    )
    parser.add_argument("--size-mib", type=int, default=32)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--udp-count", type=int, default=500)
    parser.add_argument("--req-count", type=int, default=100)
    args = parser.parse_args()

    if not os.access(args.bin, os.X_OK):
        parser.error(f"wormhole binary not found: {args.bin} (build it first)")

    cc = os.environ.get("WORMHOLE_CC", "cubic")
    sink = Sink()
    echo = TcpEcho()
    udp_echo_port = start_udp_echo()
    size = args.size_mib << 20
    chunk = 1 << 20
    mib = 1 << 20

    print(
        f"impairment: delay={args.delay_ms}ms loss={args.loss_pct}% "
        f"rate={args.rate_kbit or 'unlimited'} cc={cc}"
    )
    print("note: netem on lo delays both directions; RTT ~= 2 x delay")

    procs = []
    try:
        # Baseline through the tunnel with no impairment.
        def run_pair(label):
            transport = free_udp_port()
            tcp_pub = free_tcp_port()
            udp_pub = free_udp_port()
            cert_dir = tempfile.mkdtemp(prefix="wormhole-wan-")
            env = dict(os.environ)
            env["WORMHOLE_CERT_DIR"] = cert_dir
            server = subprocess.Popen(
                [args.bin, "server", "--transport-bind", f"127.0.0.1:{transport}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
                cwd=cert_dir,
            )
            client = subprocess.Popen(
                [
                    args.bin,
                    "client",
                    "--relay-addr",
                    f"127.0.0.1:{transport}",
                    "--insecure-skip-verify",
                    "-p",
                    f"{tcp_pub}:127.0.0.1:{sink.port}",
                    "-p",
                    f"{tcp_pub + 1}:127.0.0.1:{echo.port}",
                    "-p",
                    f"{udp_pub}:127.0.0.1:{udp_echo_port}/udp",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
                cwd=cert_dir,
            )
            procs.extend([server, client])
            try:
                if not (
                    wait_tcp_listen(tcp_pub, timeout=20)
                    and wait_tcp_listen(tcp_pub + 1, timeout=20)
                ):
                    raise RuntimeError(f"{label}: listener never came up")
                time.sleep(0.5)
                rates, cpus = [], []
                for _ in range(args.runs):
                    elapsed, cpu = measure_tcp_bulk(
                        sink, tcp_pub, size, chunk, pids=(server.pid, client.pid)
                    )
                    rates.append(size / elapsed)
                    cpus.append(cpu)
                req = measure_tcp_request_latency(tcp_pub + 1, args.req_count)
                req_reuse = measure_tcp_request_latency(
                    tcp_pub + 1, args.req_count, conn_reuse=True
                )
                udp = measure_udp_latency_retry(udp_pub, args.udp_count)
                print(f"\n{label}:")
                print(
                    f"  TCP bulk       : {statistics.median(rates) / mib:9.1f} MiB/s"
                    f"  (best {max(rates) / mib:.1f})"
                )
                print(f"  tunnel CPU     : {statistics.median(cpus):9.2f} s per run")
                print(f"  TCP request    : {req:9.1f} us (new conn)")
                print(f"  TCP req reuse  : {req_reuse:9.1f} us (one conn)")
                print(f"  UDP ping-pong  : {udp:9.1f} us RTT")
            finally:
                for p in (server, client):
                    if p.poll() is None:
                        p.terminate()
                procs.remove(server)
                procs.remove(client)

        run_pair("no impairment (loopback)")
        apply_impairment(args.delay_ms, args.loss_pct, args.rate_kbit)
        try:
            run_pair(f"impaired delay={args.delay_ms}ms loss={args.loss_pct}%")
        finally:
            clear_impairment()
        return 0
    finally:
        clear_impairment()
        for p in procs:
            if p.poll() is None:
                p.terminate()


if __name__ == "__main__":
    sys.exit(main())
