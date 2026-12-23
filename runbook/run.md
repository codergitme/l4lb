# `l4lb` Runbook

A practical, step-by-step guide to installing `l4lb`, understanding **why** each feature exists, setting up backends, understanding **weights** and load-balancing strategies, and running safely in production.

---

## Table of Contents

1. [Why Use `l4lb`?](#1-why-use-l4lb)
2. [Prerequisites & Installation](#2-prerequisites--installation)
3. [Setting Up Backends](#3-setting-up-backends)
4. [Understanding `weight` (and How Smooth Distribution Works)](#4-understanding-weight-and-how-smooth-distribution-works)
5. [Choosing a Load Balancing Strategy](#5-choosing-a-load-balancing-strategy)
6. [Configuration Parameters Explained](#6-configuration-parameters-explained)
7. [Health Checks, Failover & Backups](#7-health-checks-failover--backups)
8. [Security & Traffic Controls (ACLs, `limit_conn`, TLS SNI, PROXY Protocol)](#8-security--traffic-controls)
9. [Running, Reloading & Stopping](#9-running-reloading--stopping)
10. [Monitoring & Admin Endpoints](#10-monitoring--admin-endpoints)
11. [Troubleshooting & Common Gotchas](#11-troubleshooting--common-gotchas)

---

## 1. Why Use `l4lb`?

A **Layer 4 (L4)** load balancer forwards raw **TCP** and **UDP** connections without decrypting TLS or parsing HTTP headers. Use `l4lb` when you want:

- **Speed & Low Overhead** — no HTTP parsing, minimal memory per connection, non-blocking edge-triggered `epoll` with multi-worker `SO_REUSEPORT`.
- **Protocol Agnostic** — works for HTTP, gRPC, PostgreSQL, Redis, DNS (UDP), SSH, MQTT, or any custom TCP/UDP service.
- **TLS Passthrough** — route encrypted traffic by domain name (`sni_route`) using TLS ClientHello SNI **without** putting your private TLS keys on the load balancer.
- **Resilience** — automatic failover across healthy backends, passive failure tracking, active health checks, and `backup` pools.
- **Simple Deployment** — a single C++20 binary with zero heavy external dependencies and an nginx-`stream`-style config file.

---

## 2. Prerequisites & Installation

### Requirements
- **Linux** (uses `epoll`, `eventfd`, `accept4`, `SO_REUSEPORT`)
- **GCC ≥ 11** or **Clang ≥ 14** (C++20 support)
- **CMake ≥ 3.16**

On Ubuntu / Debian:
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake git
```

### Clone, Build & Verify

```bash
git clone https://github.com/codergitme/l4lb.git
cd l4lb

# Configure & build in Release mode
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

# Run all unit & integration tests (should show 36/36 passed)
ctest --test-dir build --output-on-failure

# Verify binary
./build/l4lb -v
./build/l4lb -t -c config/example.conf
```

### Quick Setup (recommended)

After cloning, create your own config file inside `config/` (for example `config/todo_app.conf`) following the exact format shown in [`config/example.conf`](../config/example.conf), then run:

```bash
git clone https://github.com/codergitme/l4lb.git
cd l4lb

# 1. Create your config using config/example.conf as the template/format reference
cp config/example.conf config/todo_app.conf
# Edit config/todo_app.conf with your backend IPs, ports, weights, and listen port

# 2. Start l4lb (builds automatically if build/l4lb does not exist; reuses existing build otherwise)
./l4lb.sh up config/todo_app.conf
```

*(Optional)* Install globally:
```bash
sudo install -m 0755 build/l4lb /usr/local/bin/l4lb
```

---

## 3. Setting Up Backends

A **backend** is any TCP or UDP server listening on an IP:port that `l4lb` forwards traffic to.

### Option A: Quick Local Test Backends (Python)

The repo includes a lightweight test backend at [`demo/backend.py`](../demo/backend.py) that replies with its name, port, and request count (and answers `PING\r\n` health checks with `PONG\r\n`).

**Easiest way (using [`l4lb.sh`](../l4lb.sh)):**
```bash
# 1. Start local demo backends (3 weighted + 1 backup on 19001-19004)
./l4lb.sh backends start

# 2. Build (if needed), validate config, and start ONLY the load balancer
./l4lb.sh up demo/demo.conf

# 3. Send a few requests and watch them distribute
for i in $(seq 1 9); do
  echo "HELLO" | nc -w 1 127.0.0.1 18080
done

# 4. Inspect live health or stop cleanly
./l4lb.sh status
./l4lb.sh down            # stops l4lb only
./l4lb.sh backends stop   # stops local demo backends
```

**Manual way (separate commands):**
```bash
# Start 3 primary backends + 1 backup
python3 demo/backend.py --name backend-1 --port 19001 &
python3 demo/backend.py --name backend-2 --port 19002 &
python3 demo/backend.py --name backend-3 --port 19003 &
python3 demo/backend.py --name backup-1  --port 19004 &

# Start l4lb in front of them
./build/l4lb -c demo/demo.conf
```

Or run the automated demo (tests weights, failover, backup fallback, and admin API):
```bash
./l4lb.sh demo
# (or: python3 demo/run_demo.py)
```

### Option B: Standard Real-World HTTP Backend (`traefik/whoami`)

`traefik/whoami` is a tiny Go HTTP server commonly used to test nginx, Traefik, and HAProxy.

```bash
# Requires Go
git clone --depth 1 https://github.com/traefik/whoami.git demo/backends/whoami
(cd demo/backends/whoami && go build -o whoami .)

# Run the built-in 100,000-request benchmark (requires demo/bench compiled)
(cd demo && go build -o bench bench.go)
./demo/run_100k_bench.sh
```

### Option C: Your Own Production Backends

Just list each backend's IP and port inside an `upstream { ... }` block:
```nginx
upstream my_api {
    algorithm round_robin;
    server 10.0.1.10:8080 weight=2;
    server 10.0.1.11:8080 weight=2;
    server 10.0.1.12:8080 weight=1;
}
```
Make sure your backends:
1. Are reachable from the `l4lb` host on the configured port.
2. Listen on `0.0.0.0:<port>` (or the private interface IP), not just `127.0.0.1`, if they run on separate machines.
3. Have enough file descriptors (`ulimit -n`) and listen backlog to accept traffic from `l4lb`.

---

## 4. Understanding `weight` (and How Smooth Distribution Works)

### What is `weight`?
`weight` tells `l4lb` **how much traffic a backend should receive relative to the others**.

- Default is `weight=1`.
- Higher weight = more traffic.
- It is a **ratio**, not a percentage.

Example:
```nginx
upstream app {
    algorithm round_robin;
    server 10.0.1.10:8080 weight=5;   # gets 5 / 9 = 55.6% of traffic
    server 10.0.1.11:8080 weight=3;   # gets 3 / 9 = 33.3% of traffic
    server 10.0.1.12:8080 weight=1;   # gets 1 / 9 = 11.1% of traffic
}
```

### Why use weights?
- **Mixed hardware**: Give an 8-core server `weight=4` and a 2-core server `weight=1`.
- **Canary releases**: Send `weight=9` to the stable version and `weight=1` (10%) to the new version.
- **Gradual warm-up**: Start a fresh server at a lower weight, then raise it and reload (`SIGHUP`).

### What makes `round_robin` *smooth*?
A naive weighted round-robin sends **5 requests in a row** to server A, then 3 to B, then 1 to C — creating mini-spikes on server A.

`l4lb` uses nginx-style **Smooth Weighted Round-Robin**:
- Each request adds every backend's `weight` to its running `current_weight`.
- It picks the backend with the highest `current_weight`, then subtracts `total_weight` from that backend.

Result for `weight=5, 3, 1` over 18 requests:
```text
b2 -> b1 -> b3 -> b1 -> b2 -> b1 -> b2 -> b1 -> b1 -> b2 -> b1 -> b3 -> b1 -> b2 -> b1 -> b2 -> b1 -> b1
```
Out of 900 requests, the exact split is **`500 : 300 : 100`** — zero clumping, exact ratio.

### How `weight` affects other algorithms
- `least_conn`: picks the backend with the lowest **`active_conns / weight`**. A server with `weight=2` gets roughly twice as many concurrent connections as `weight=1`.
- `consistent_hash`: a server with `weight=2` gets **twice as many virtual nodes** on the hash ring.
- `random_two`: compares **`active_conns / weight`** of two randomly chosen backends.
- `ip_hash`: ignores weight (maps `hash(client_ip) % available_count`).

---

## 5. Choosing a Load Balancing Strategy

| Strategy | Directive | How It Picks | Best When |
|---|---|---|---|
| **Smooth Weighted Round-Robin** | `algorithm round_robin;` | Cycles evenly by `weight` | Most requests take similar time |
| **Weighted Least Connections** | `algorithm least_conn;` | Lowest `active_conns / weight` | Some requests are slow or long-lived (DB, WebSockets, gRPC) |
| **IP Hash** | `algorithm ip_hash;` | `hash(client_ip) % N` | Same client should hit the same backend |
| **Consistent Hash** | `algorithm consistent_hash;` | FNV-1a ring (`virtual_nodes`) | Backends scale up/down often and you want minimal reshuffling |
| **Power of Two Choices** | `algorithm random_two;` | Picks 2 random, chooses lighter | Very high concurrency with minimal lock contention |

---

## 6. Configuration Parameters Explained

### Global Block (top of file)

| Parameter | Default / Example | What It Does & Why |
|---|---|---|
| `worker_processes` | `auto` (or `1..N`) | Number of worker threads using `SO_REUSEPORT`. Use `auto` to match CPU cores. |
| `log_level` | `info` | One of `trace`, `debug`, `info`, `warn`, `error`, `fatal`. Use `warn` for benchmarks/prod. |
| `log_json` | `off` | Set `on` to emit structured JSON logs (great for Loki / ELK / Datadog). |
| `log_file` | *(stderr)* | Optional file path to write logs to. |
| `admin_listen` | `127.0.0.1:9090` | Enables the HTTP admin/metrics server. Keep it bound to localhost or an internal IP. |
| `max_connections` | `65536` | Global cap on simultaneous connections across all listeners. |

### `upstream <name> { ... }` Block

| Parameter | Example | What It Does & Why |
|---|---|---|
| `algorithm` | `least_conn;` | Balancing strategy for this pool. |
| `virtual_nodes` | `150;` | Virtual nodes per unit weight for `consistent_hash` (higher = smoother ring). |
| `server <ip:port>` | `server 10.0.1.10:8080 ...;` | Adds a backend server to the pool. |
| `weight=N` | `weight=3` | Relative traffic share (default `1`). |
| `max_conns=N` | `max_conns=500` | Caps concurrent active connections to this backend (`0` = unlimited). |
| `max_fails=N` | `max_fails=3` | Consecutive failures before marking the backend passively unavailable. |
| `fail_timeout=T` | `fail_timeout=10s` | How long to wait before sending a single half-open recovery probe. |
| `backup` | `backup` | Only used when **all** primary backends are down or at `max_conns`. |
| `down` | `down` | Administratively disables a backend (for maintenance) without deleting it. |

### `health_check { ... }` Sub-block (inside `upstream`)

| Parameter | Example | What It Does & Why |
|---|---|---|
| `interval` | `5s;` | Time between active probes per backend. |
| `timeout` | `2s;` | Max time to wait for connect + probe response. |
| `rise` | `2;` | Consecutive successes required to mark a `DOWN` backend back `UP`. |
| `fall` | `3;` | Consecutive failures required to mark an `UP` backend `DOWN`. |
| `send` | `"PING\r\n";` | Optional bytes sent after TCP connect. Omit for a pure TCP-connect check. |
| `expect` | `"PONG";` | Optional substring required in the backend's reply. |

### `server { ... }` Listener Block (inside `stream`)

| Parameter | Example | What It Does & Why |
|---|---|---|
| `server_name` | `app_tcp;` | Friendly name shown in logs, `/stats`, and `/metrics`. |
| `listen` | `0.0.0.0:8000;` | Bind IP:port. Add `udp` for UDP proxying (`listen 0.0.0.0:5353 udp;`). |
| `proxy_pass` | `app_backend;` | Default upstream pool name to forward traffic to. |
| `proxy_connect_timeout` | `3s;` | Max time to wait for the TCP connection to a backend. |
| `proxy_timeout` | `60s;` | Idle read/write timeout before closing a quiet connection or UDP session. |
| `buffer_size` | `32k;` | Per-direction I/O buffer size. Larger helps high-bandwidth streams. |
| `proxy_protocol` | `on;` | Prepends a PROXY protocol v1 header so backends see the real client IP. |
| `ssl_preread` | `on;` | Peeks at TLS ClientHello SNI without decrypting TLS. |
| `sni_route` | `api.example.com tls_api;` | Routes matching SNI hostnames (exact or `*.wildcard`) to another upstream. |
| `allow` / `deny` | `allow 10.0.0.0/8;` | First-match-wins IPv4/IPv6 CIDR access control list (`deny all;` supported). |
| `limit_conn` | `100;` | Max concurrent connections allowed from a single client IP. |

Duration suffixes: `ms`, `s`, `m`, `h` (e.g., `500ms`, `5s`, `2m`).
Size suffixes: `b`, `k`, `m` (e.g., `4k`, `32k`, `1m`).

---

## 7. Health Checks, Failover & Backups

`l4lb` protects traffic in **three layers**:

1. **Immediate Connect Failover** — if a backend refuses a connection (`ECONNREFUSED`) or times out, `l4lb` skips it and retries another untried healthy backend automatically.
2. **Passive Health Checks** — after `max_fails` consecutive errors, the backend is paused for `fail_timeout`. When the window expires, only **one** probe is allowed through (half-open CAS) to avoid stampeding a recovering server.
3. **Active Health Checks** — a background thread probes every backend every `interval`. Backends flip `DOWN` after `fall` failures and back `UP` after `rise` successes — even before a client hits them.

If every primary backend is unavailable, traffic automatically falls back to servers marked `backup`.

---

## 8. Security & Traffic Controls

- **CIDR ACLs** (first-match-wins, default allow if no rule matches):
  ```nginx
  allow 127.0.0.1/32;
  allow 10.0.0.0/8;
  deny all;
  ```
  IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) are automatically unwrapped when matching IPv4 rules.

- **Per-IP Connection Limiting** (`limit_conn 100;`): uses a 64-way sharded limiter to block a single client IP from exhausting sockets without slowing down other workers.

- **PROXY Protocol v1** (`proxy_protocol on;`): sends `PROXY TCP4 <client_ip> <proxy_ip> <client_port> <proxy_port>\r\n` to the backend. **Only enable this if your backend expects PROXY protocol!**

- **TLS SNI Passthrough** (`ssl_preread on;`):
  ```nginx
  ssl_preread on;
  sni_route api.example.com api_pool;
  sni_route *.example.com web_pool;
  proxy_pass default_tls_pool;
  ```
  Your TLS certificates stay on the backends; `l4lb` never decrypts traffic.

---

## 9. Running, Reloading & Stopping

### Using `l4lb.sh` (recommended)
```bash
./l4lb.sh start /path/to/l4lb.conf   # Validate config (-t) and start in background
./l4lb.sh status                     # Show PIDs and live /upstreams health
./l4lb.sh logs                       # Tail .run/l4lb.log
./l4lb.sh reload                     # Validate config and hot-reload (SIGHUP)
./l4lb.sh restart /path/to/l4lb.conf # Stop and start
./l4lb.sh stop                       # Graceful shutdown (SIGTERM)
```

### Direct binary & signals
```bash
# 1. Always validate config before starting or reloading
./build/l4lb -t -c /path/to/l4lb.conf

# 2. Start
./build/l4lb -c /path/to/l4lb.conf

# 3. Hot reload config without restarting the process
kill -HUP $(pgrep l4lb)

# 4. Graceful shutdown (stops accepting, drains, closes cleanly)
kill -TERM $(pgrep l4lb)
```

---

## 10. Monitoring & Admin Endpoints

With `admin_listen 127.0.0.1:9090;`:

```bash
# Liveness probe (returns "ok")
curl -i http://127.0.0.1:9090/healthz

# Live upstream pool config, health, weights, and fail counts
curl -s http://127.0.0.1:9090/upstreams | python3 -m json.tool

# Global, per-listener, and per-backend counters (live UP/DOWN synced)
curl -s http://127.0.0.1:9090/stats | python3 -m json.tool

# Prometheus scrape endpoint
curl -s http://127.0.0.1:9090/metrics
```

---

## 11. Troubleshooting & Common Gotchas

| Symptom | Likely Cause | Fix |
|---|---|---|
| `Too many open files` / `EMFILE` warnings | OS `ulimit -n` is too low for high concurrency | Increase FD limit: `ulimit -n 65536` |
| Backend receives garbage `PROXY TCP4 ...` | `proxy_protocol on;` enabled for a backend that doesn't parse it | Set `proxy_protocol off;` or enable PROXY protocol on the backend |
| Keep-alive requests all hit one backend | Expected at Layer 4! A single TCP socket stays pinned to its chosen backend | Open multiple connections (or test with `Connection: close`) to see L4 distribution |
| Client gets dropped immediately | Blocked by `deny` ACL or hit `limit_conn` | Check `acl_denied_total` and `limit_conn_rejected_total` in `/stats` |
| Backend stays `DOWN` in `/upstreams` | Health check `send`/`expect` mismatch or backend unreachable | Verify `nc <ip> <port>` and exact `expect` substring; check `health_checks_failed` in `/stats` |
| Config fails with duplicate listener error | Two `server` blocks bind the same IP:port and protocol | Give each listener a unique IP:port (TCP and UDP may share a port) |
| Build fails on non-Linux OS | `l4lb` uses Linux-specific `epoll`, `eventfd`, `accept4`, `SO_REUSEPORT` | Build and run on Linux (native, VM, Docker, or WSL2) |
