#!/usr/bin/env python3
"""End-to-end demo: start backends, run l4lb in front, measure strategy effectiveness."""

import collections
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_SCRIPT = os.path.join(ROOT, "demo", "backend.py")
DEMO_CONF = os.path.join(ROOT, "demo", "demo.conf")
L4LB_BIN = os.path.join(ROOT, "build", "l4lb")

LB_ADDR = ("127.0.0.1", 18080)
ADMIN_URL = "http://127.0.0.1:19090"

BACKENDS = [
    ("backend-1", 19001, 5, False),
    ("backend-2", 19002, 3, False),
    ("backend-3", 19003, 1, False),
    ("backup-1",  19004, 1, True),
]


def wait_for_port(host: str, port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for {host}:{port}")


def send_request(timeout: float = 2.0) -> tuple[str, float]:
    t0 = time.perf_counter()
    with socket.create_connection(LB_ADDR, timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"HELLO\n")
        resp = s.recv(1024).decode("utf-8", errors="replace").strip()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    # Parse backend=<name>
    name = "ERROR"
    for part in resp.split():
        if part.startswith("backend="):
            name = part.split("=", 1)[1]
            break
    return name, dt_ms


def run_burst(count: int) -> tuple[collections.Counter, list[str], list[float], int]:
    counts: collections.Counter = collections.Counter()
    seq: list[str] = []
    latencies: list[float] = []
    errors = 0
    for _ in range(count):
        try:
            name, dt_ms = send_request()
            counts[name] += 1
            if len(seq) < 18:
                seq.append(name)
            latencies.append(dt_ms)
        except OSError:
            errors += 1
    latencies.sort()
    return counts, seq, latencies, errors


def pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    idx = min(len(vals) - 1, int(len(vals) * p))
    return vals[idx]


def main() -> int:
    procs: dict[str, subprocess.Popen] = {}
    lb_proc: subprocess.Popen | None = None
    try:
        # 1. Start backends
        for name, port, _w, _b in BACKENDS:
            p = subprocess.Popen(
                [sys.executable, BACKEND_SCRIPT, "--name", name, "--port", str(port)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs[name] = p
            wait_for_port("127.0.0.1", port)

        # 2. Start l4lb in front of backends
        lb_proc = subprocess.Popen(
            [L4LB_BIN, "-c", DEMO_CONF],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_for_port(*LB_ADDR)
        wait_for_port("127.0.0.1", 19090)
        # Allow one active health check cycle to settle
        time.sleep(0.3)

        print("=== Phase 1: Smooth Weighted Round-Robin (weights 5:3:1, 900 requests) ===")
        t0 = time.perf_counter()
        counts, seq, lats, errors = run_burst(900)
        elapsed = time.perf_counter() - t0
        print(f"Elapsed: {elapsed:.3f}s | Throughput: {900 / elapsed:.1f} req/s | Errors: {errors}")
        print(f"Latency: p50={pct(lats, 0.50):.2f}ms  p95={pct(lats, 0.95):.2f}ms  p99={pct(lats, 0.99):.2f}ms")
        print("First 18 picks (smoothness check):")
        print("  " + " -> ".join(s.replace("backend-", "b") for s in seq))
        print("Distribution vs Expected:")
        expected = {"backend-1": 500, "backend-2": 300, "backend-3": 100, "backup-1": 0}
        for name, _port, w, bkp in BACKENDS:
            label = f"{name} ({'backup' if bkp else f'w={w}'})"
            exp = expected[name]
            got = counts[name]
            print(f"  {label:<20} got={got:>4}  expected={exp:>4}  diff={got - exp:+d}")

        print("\n=== Phase 2: Failover (stop backend-1, wait 1.5s for active HC) ===")
        procs["backend-1"].terminate()
        procs["backend-1"].wait(timeout=3)
        time.sleep(1.5)
        counts2, _seq2, lats2, errors2 = run_burst(200)
        print(f"Errors: {errors2} | p50={pct(lats2, 0.50):.2f}ms  p95={pct(lats2, 0.95):.2f}ms")
        for name, _port, _w, _bkp in BACKENDS:
            print(f"  {name:<12} got={counts2[name]}")

        print("\n=== Phase 3: All Primaries Down -> Backup Fallback ===")
        for name in ("backend-2", "backend-3"):
            procs[name].terminate()
            procs[name].wait(timeout=3)
        time.sleep(1.5)
        counts3, _seq3, _lats3, errors3 = run_burst(50)
        print(f"Errors: {errors3}")
        for name, _port, _w, _bkp in BACKENDS:
            print(f"  {name:<12} got={counts3[name]}")

        print("\n=== Phase 4: Admin /upstreams & /stats snapshot ===")
        with urllib.request.urlopen(f"{ADMIN_URL}/upstreams", timeout=2) as r:
            print("GET /upstreams ->", r.status, r.read().decode("utf-8"))
        with urllib.request.urlopen(f"{ADMIN_URL}/stats", timeout=2) as r:
            stats = json.loads(r.read().decode("utf-8"))
            print("GET /stats ->", json.dumps(stats, indent=2)[:800])

    finally:
        if lb_proc and lb_proc.poll() is None:
            lb_proc.send_signal(signal.SIGTERM)
            try:
                lb_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                lb_proc.kill()
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
    return 0


if __name__ == "__main__":
    sys.exit(main())
