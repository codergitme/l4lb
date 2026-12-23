<p align="center">
  <img src="assets/logo-red.svg" alt="l4lb — High-Performance C++20 L4 Load Balancer" width="640" />
</p>

<p align="center">
  <strong>An nginx-stream-style, high-performance Layer 4 (TCP &amp; UDP) load balancer written in modern C++20.</strong><br/>
  Zero heavy external dependencies &middot; Linux <code>epoll</code> edge-triggered reactor &middot; Multi-worker <code>SO_REUSEPORT</code>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/C%2B%2B-20-blue?style=flat-square&logo=cplusplus" alt="C++20" />
  <img src="https://img.shields.io/badge/platform-Linux%20epoll-0ea5e9?style=flat-square&logo=linux" alt="Linux epoll" />
  <img src="https://img.shields.io/badge/tests-36%2F36%20passing-22c55e?style=flat-square" alt="Tests passing" />
  <img src="https://img.shields.io/badge/warnings-0-16a34a?style=flat-square" alt="Zero warnings" />
  <img src="https://img.shields.io/badge/deps-STL%20%2B%20POSIX-6366f1?style=flat-square" alt="Zero external deps" />
</p>

---

## Features

- **High-Throughput Reactor Engine**
  - Non-blocking edge-triggered `epoll` event loop (`EPOLLET`) with `eventfd` wakeup and batched event dispatch (`512` initial, auto-scaling up to `8192`).
  - Multi-worker `SO_REUSEPORT` scaling (`worker_processes auto;` detects CPU cores automatically).
  - `accept4(..., SOCK_NONBLOCK | SOCK_CLOEXEC)` drain loop with `EMFILE`/`ENFILE` throttled backoff to prevent CPU spin under FD exhaustion.
  - Tuned sockets (`TCP_NODELAY`, `SO_KEEPALIVE`, `SO_REUSEADDR`, listen backlog `4096`, `MSG_NOSIGNAL`).
- **TCP & UDP Proxying**
  - Full bidirectional non-blocking TCP proxy with connect/idle timeouts, backpressure (read pause/resume on buffer watermarks), half-close (`SHUT_WR`) propagation, and error-drain ordering so buffered bytes are never dropped.
  - UDP session proxy with bounded NAT session table and oldest-idle eviction (prevents unbounded memory growth under UDP floods).
- **Load Balancing Strategies**
  - `round_robin` — Smooth weighted round-robin (nginx-style, zero-allocation flat slot cache, overflow-safe saturating weights).
  - `least_conn` — Weighted least active connections (`active_conns / weight`) with round-robin tie-breaking.
  - `ip_hash` — Deterministic client IP affinity.
  - `consistent_hash` — FNV-1a ring with configurable `virtual_nodes` for minimal remapping on backend churn.
  - `random_two` — Power of Two Choices picking the lighter of two random backends.
  - Full support for `weight`, `max_conns`, `backup` fallback pools, and `down` flags.
- **Health Checks & Resilience**
  - **Passive**: `max_fails` / `fail_timeout` failure tracking with single-probe CAS half-open recovery (prevents thundering-herd stampedes).
  - **Active**: Background TCP probe thread with non-blocking `connect` + `poll`, optional `send`/`expect` payload matching, and `rise`/`fall` thresholds.
  - **Failover**: Bounded per-connection retry across untried healthy backends on immediate or async connect errors.
- **Protocol & Security Controls**
  - **PROXY protocol v1**: Strict builder/parser & header injection (`TCP4`/`TCP6`/`UNKNOWN`, 107-byte cap, port `1..65535`).
  - **TLS SNI Passthrough**: Bounds-checked ClientHello SNI parser (supports fragmented multi-record handshakes & wildcard `*.example.com` rules) without terminating TLS.
  - **CIDR ACLs**: First-match-wins IPv4/IPv6 `allow`/`deny` rules (including IPv4-mapped IPv6 `::ffff:a.b.c.d` unwrapping).
  - **Rate Limiting**: 64-way sharded per-IP `limit_conn` limiter with lock-free unlimited fast path.
- **Operations & Observability**
  - Declarative nginx-stream-inspired config parser with line-numbered errors and semantic validation (`-t`).
  - Graceful shutdown (`SIGINT`/`SIGTERM`) and live hot config reload (`SIGHUP`).
  - Thread-safe structured logger (plain text or JSON).
  - Embedded HTTP/1.1 admin server with `/healthz`, `/stats` (JSON), `/metrics` (Prometheus text), and `/upstreams`, with `16 KB` header cap and `2s` deadline protection.

---

## Architecture

```mermaid
flowchart LR
    C["Clients (TCP / UDP / TLS)"] --> L["SO_REUSEPORT Listeners\n(worker_processes auto)"]
    subgraph Workers["Worker Threads (epoll ET)"]
        direction TB
        L --> ACL["CIDR ACL & Sharded limit_conn"]
        ACL --> SNI["Optional TLS SNI Peek\n/ PROXY Protocol v1"]
        SNI --> LB["Load Balancer\n(RR / LeastConn / Hash / RandomTwo)"]
    end
    LB --> B1["Backend 1"]
    LB --> B2["Backend 2"]
    LB --> B3["Backend 3 (backup)"]
    HC["Active TCP Health Checker\n(rise / fall / send-expect)"] -.probes.-> B1 & B2 & B3
    ADM["HTTP Admin Server\n/healthz /stats /metrics /upstreams"] -.live sync.-> LB
```

---

## Benchmarks

Tested on Linux (4 CPU cores, Release build `-O2 -Wall -Wextra -Wpedantic`) with `l4lb` (`worker_processes auto;`) in front of **3 real [`traefik/whoami`](https://github.com/traefik/whoami) backends** — the standard Go backend used to test nginx, Traefik, and HAProxy load balancers.

### 100,000 Requests — Direct Baseline vs `l4lb` → 3× `traefik/whoami` (`round_robin`)

**Keep-Alive (100,000 requests, concurrency=64)**

| Target | Succeeded | Failed | Elapsed | Throughput | min | p50 | p95 | p99 | max | Distribution |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Direct → `whoami-1` | 100,000 | 0 | 12.227s | 8,178.4 req/s | 0.15 ms | 3.94 ms | 24.83 ms | 36.76 ms | 88.00 ms | `100.0%` |
| **Via `l4lb` → 3× `whoami`** | **100,000** | **0** | **10.813s** | **9,248.2 req/s** | 0.20 ms | 5.20 ms | **18.32 ms** | **25.33 ms** | **58.70 ms** | `33.8% / 32.5% / 33.7%` |

**New TCP Connections (10,000 requests, `Connection: close`, concurrency=32)**

| Target | Succeeded | Failed | Elapsed | Throughput | min | p50 | p95 | p99 | max | Distribution |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Direct → `whoami-1` | 10,000 | 0 | 1.638s | 6,103.3 req/s | 0.30 ms | 4.64 ms | 11.11 ms | 16.10 ms | 31.39 ms | `100.0%` |
| **Via `l4lb` → 3× `whoami`** | **10,000** | **0** | **1.991s** | **5,022.3 req/s** | 0.58 ms | 5.65 ms | 12.96 ms | 18.05 ms | 33.22 ms | **`33.3% / 33.3% / 33.3%`** (`3333 : 3333 : 3334`) |

Admin `/stats` & Prometheus `/metrics` after both runs confirmed:
- `l4lb_connections_total`: `10095`, `l4lb_active_connections`: **`0`** (zero leaked sockets), `l4lb_errors_total`: **`0`**
- `l4lb_bytes_in_total`: `10,750,000` (10.75 MB), `l4lb_bytes_out_total`: `36,900,000` (36.90 MB)
- Per-backend TCP connections: **`3365 : 3365 : 3365`** (`0` failures, `0` connect errors, average backend connect latency **`0.419 ms / 0.440 ms / 0.436 ms`**)
- Gains vs pre-hardening build: **+2.1%** keep-alive throughput (`9,057.8 → 9,248.2 req/s`), **+9.8%** new-conn throughput (`4,573.4 → 5,022.3 req/s`), new-conn p99 **`20.62 → 18.05 ms`** (`−12.5%`).

### Weighted Smoothness & Failover Demo (`5:3:1` + `backup`)

Running `python3 demo/run_demo.py`:
- **900 requests (`weights 5:3:1`)**: exact `500 : 300 : 100 : 0` (`diff = +0`), **1,621.5 req/s**, **p50 = 0.58 ms**, **p99 = 1.01 ms**, **0 errors**
- **Failover (`backend-1` killed)**: exact `0 : 150 : 50 : 0`, **0 errors**
- **Total primary outage**: `0 : 0 : 0 : 50` (routed cleanly to `backup-1`), **0 errors**
- **`/stats` & `/upstreams`**: both report live `UP`/`DOWN` state consistently

---

## Quick Start

> Looking for a beginner-friendly step-by-step guide (why use `l4lb`, how to set up backends, what `weight` means, and every parameter explained)? See the **[`l4lb` Runbook](runbook/run.md)**.

### One-Command Quick Start (`l4lb.sh`)

After cloning, create your own config inside `config/` (for example `config/todo_app.conf`) following the format in [`config/example.conf`](config/example.conf), then run:

```bash
./l4lb.sh up config/todo_app.conf  # Builds if needed (reuses existing build), validates config & starts l4lb
./l4lb.sh status                    # Check l4lb status and live /upstreams health
./l4lb.sh reload                    # Validate config and hot-reload (SIGHUP)
./l4lb.sh test                      # Run all 36 unit & integration tests
./l4lb.sh down                      # Gracefully stop l4lb
```

### Build & Test

Requires **Linux**, **CMake ≥ 3.16**, and a **C++20 compiler** (tested with GCC 13.3).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Test suite status: **36 / 36 passing** (`22` unit tests + `14` end-to-end integration tests covering TCP weighted RR, multi-backend failover, PROXY protocol v1, TLS SNI passthrough, CIDR ACLs, UDP echo, admin endpoints, active health check recovery, 100-client concurrent burst, abrupt RST, half-close propagation, and graceful shutdown).

### Run `l4lb`

```bash
# Validate configuration syntax & semantics
./build/l4lb -t -c config/example.conf

# Start the load balancer
./build/l4lb -c config/example.conf
```

### Run the Benchmarks & Demo

```bash
# Weighted 5:3:1 smoothness & failover demo (Python backends)
python3 demo/run_demo.py

# 100,000-request benchmark against 3 real traefik/whoami backends
./demo/run_100k_bench.sh
```

---

## CLI Flags & Signals

| Flag | Description |
|---|---|
| `-c <file>` | Path to configuration file |
| `-t` | Test configuration syntax and semantics, then exit |
| `-v` | Print version (`l4lb 1.0.0`) and exit |
| `-h` | Show usage help and exit |

| Signal | Action |
|---|---|
| `SIGHUP` | Hot-reload configuration file without full process restart |
| `SIGTERM` / `SIGINT` | Graceful shutdown (stop accepting, drain, close admin & health checker) |
| `SIGPIPE` | Ignored (all socket writes use `MSG_NOSIGNAL`) |

---

## Configuration Reference

Configurations use an nginx-`stream`-inspired block syntax. See [`config/example.conf`](config/example.conf) for a complete example.

```nginx
worker_processes auto;
log_level info;
log_json off;
admin_listen 127.0.0.1:9090;
max_connections 65536;

stream {
    upstream app_backend {
        algorithm least_conn;

        server 10.0.1.10:8080 weight=3 max_conns=500 max_fails=3 fail_timeout=10s;
        server 10.0.1.11:8080 weight=2 max_conns=500 max_fails=3 fail_timeout=10s;
        server 10.0.1.12:8080 weight=1 backup;

        health_check {
            interval 5s;
            timeout 2s;
            rise 2;
            fall 3;
            send "PING\r\n";
            expect "PONG";
        }
    }

    server {
        server_name app_tcp;
        listen 0.0.0.0:8000;
        proxy_pass app_backend;
        proxy_protocol on;
        proxy_connect_timeout 3s;
        proxy_timeout 60s;
        buffer_size 32k;

        allow 127.0.0.1/32;
        allow 10.0.0.0/8;
        deny all;
        limit_conn 100;
    }

    server {
        server_name tls_passthrough;
        listen 0.0.0.0:8443;
        ssl_preread on;
        sni_route api.example.com app_backend;
        sni_route *.example.com app_backend;
        proxy_pass app_backend;
    }

    server {
        server_name dns_udp;
        listen 0.0.0.0:5353 udp;
        proxy_pass app_backend;
        proxy_timeout 30s;
    }
}
```

### Load Balancing Directives

| Directive | Algorithm | Best For |
|---|---|---|
| `round_robin` | Smooth weighted RR | Uniform request cost, weighted capacity |
| `least_conn` | Weighted `active_conns / weight` | Long-lived or uneven-latency connections |
| `ip_hash` | Client IP modulo pool | Simple IP stickiness |
| `consistent_hash` | FNV-1a ring (`virtual_nodes`) | Minimal remapping when backends scale |
| `random_two` | Power of Two Choices | Low-contention scaling under high concurrency |

---

## Admin & Observability Endpoints

When `admin_listen` is configured, `l4lb` serves an embedded HTTP/1.1 endpoint:

| Endpoint | Content-Type | Description |
|---|---|---|
| `GET /healthz` | `text/plain` | Liveness check (`200 ok`) |
| `GET /stats` | `application/json` | Global, per-listener, and live per-backend counters & health |
| `GET /metrics` | `text/plain; version=0.0.4` | Prometheus metrics exposition |
| `GET /upstreams` | `application/json` | Live upstream pool configurations, weights, states, and fail counts |

---

## Project Layout

```text
l4lb/
├── assets/
│   └── logo-red.svg          # Custom SVG logo (red & black)
├── config/
│   └── example.conf          # Full-featured example configuration
├── demo/
│   ├── backend.py            # Simple TCP backend for smoothness & failover demo
│   ├── demo.conf             # Weighted 5:3:1 + backup demo config
│   ├── run_demo.py           # Automated demo runner
│   ├── whoami_bench.conf     # Config for 3× traefik/whoami benchmark
│   ├── bench.go              # Concurrent Go load generator
│   └── run_100k_bench.sh     # 100k keep-alive + 10k new-conn benchmark script
├── include/l4lb/             # Public C++20 headers (12 modules)
├── runbook/
│   └── run.md                # Beginner-friendly setup, weight & tuning guide
├── src/                      # Core implementation (13 .cpp files)
├── tests/                    # Zero-dependency unit & integration suite (36 tests)
├── CMakeLists.txt
└── l4lb.sh                   # One-command build, backend & lifecycle helper
```
