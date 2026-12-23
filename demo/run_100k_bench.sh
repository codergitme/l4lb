#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WHOAMI="$ROOT/demo/backends/whoami/whoami"
BENCH="$ROOT/demo/bench"
L4LB="$ROOT/build/l4lb"
CONF="$ROOT/demo/whoami_bench.conf"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${PIDS[@]:-}"; do
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT

"$WHOAMI" -name whoami-1 -port 20001 >/dev/null 2>&1 & PIDS+=($!)
"$WHOAMI" -name whoami-2 -port 20002 >/dev/null 2>&1 & PIDS+=($!)
"$WHOAMI" -name whoami-3 -port 20003 >/dev/null 2>&1 & PIDS+=($!)
sleep 0.4

"$L4LB" -c "$CONF" >/dev/null 2>&1 & PIDS+=($!)
sleep 0.6

echo "=== Test A: 100,000 HTTP requests (keep-alive, c=64) via l4lb -> 3x traefik/whoami ==="
"$BENCH" -url http://127.0.0.1:20080/ -n 100000 -c 64 -keepalive=true

echo ""
echo "=== Test B: 10,000 new TCP connections (Connection: close, c=32) -> L4 round_robin distribution ==="
"$BENCH" -url http://127.0.0.1:20080/ -n 10000 -c 32 -keepalive=false

echo ""
echo "=== Admin /stats snapshot ==="
curl -s http://127.0.0.1:20090/stats
echo ""
