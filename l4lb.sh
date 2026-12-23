#!/usr/bin/env bash
# l4lb.sh - Simple CLI helper to build, start backends, manage l4lb, and run checks.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$ROOT/build"
BIN="$BUILD_DIR/l4lb"
RUN_DIR="$ROOT/.run"
PID_FILE="$RUN_DIR/l4lb.pid"
LOCK_FILE="$RUN_DIR/l4lb.lock"
LOG_FILE="$RUN_DIR/l4lb.log"
CONF_FILE_STATE="$RUN_DIR/l4lb.conf"
BACKENDS_PID_FILE="$RUN_DIR/backends.pids"
DEFAULT_CONF="$ROOT/config/example.conf"
BACKEND_SCRIPT="$ROOT/demo/backend.py"
ADMIN_URL="http://127.0.0.1:9090"

assert_not_symlink() {
    local file="$1"
    if [[ -L "$file" ]]; then
        echo "[l4lb] Error: refusing to write to symlink: $file" >&2
        exit 1
    fi
}

assert_not_symlink "$RUN_DIR"
mkdir -p "$RUN_DIR"
chmod 700 "$RUN_DIR"

is_running() {
    local pid="$1"
    [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null
}

is_l4lb_pid() {
    local pid="$1"
    is_running "$pid" || return 1
    if [[ -r "/proc/$pid/comm" ]]; then
        local comm
        comm="$(cat "/proc/$pid/comm" 2>/dev/null || true)"
        [[ "$comm" == "l4lb" ]] && return 0
    fi
    if [[ -r "/proc/$pid/cmdline" ]]; then
        local cmdline
        cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
        [[ "$cmdline" == *"$BIN"* || "$cmdline" == *"/l4lb "* ]] && return 0
    fi
    return 1
}

is_demo_backend_pid() {
    local pid="$1"
    is_running "$pid" || return 1
    if [[ -r "/proc/$pid/cmdline" ]]; then
        local cmdline
        cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
        [[ "$cmdline" == *"$BACKEND_SCRIPT"* || "$cmdline" == *"demo/backend.py"* ]] && return 0
    fi
    return 1
}

with_lock() {
    if command -v flock >/dev/null 2>&1; then
        assert_not_symlink "$LOCK_FILE"
        local lock_fd
        exec {lock_fd}>"$LOCK_FILE"
        flock -x "$lock_fd"
        "$@"
        local rc=$?
        flock -u "$lock_fd" 2>/dev/null || true
        exec {lock_fd}>&-
        return "$rc"
    else
        "$@"
    fi
}

abs_path() {
    local p="$1"
    if command -v realpath >/dev/null 2>&1; then
        realpath "$p"
    else
        local dir base
        dir="$(cd "$(dirname "$p")" && pwd)"
        base="$(basename "$p")"
        echo "$dir/$base"
    fi
}

read_pid() {
    local file="$1"
    if [[ -f "$file" ]]; then
        tr -d '[:space:]' < "$file"
    fi
}

cmd_build() {
    echo "[l4lb] Configuring and building (Release)..."
    cmake -S "$ROOT" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release
    cmake --build "$BUILD_DIR" -j
    echo "[l4lb] Build complete: $BIN"
}

ensure_built() {
    if [[ -x "$BIN" ]]; then
        echo "[l4lb] Using existing build: $BIN"
    else
        cmd_build
    fi
}

resolve_config() {
    local input="${1:-$DEFAULT_CONF}"
    if [[ -f "$input" ]]; then
        abs_path "$input"
        return 0
    fi
    if [[ -f "$ROOT/$input" ]]; then
        abs_path "$ROOT/$input"
        return 0
    fi
    if [[ -f "$ROOT/config/$input" ]]; then
        abs_path "$ROOT/config/$input"
        return 0
    fi
    echo "[l4lb] Error: config file not found: $input" >&2
    echo "[l4lb] Hint: create config/<your_app>.conf using config/example.conf as a reference." >&2
    exit 1
}

cmd_backends_start() {
    if [[ -f "$BACKENDS_PID_FILE" ]]; then
        local any_alive=0
        while IFS=: read -r name port pid; do
            if is_demo_backend_pid "${pid:-}"; then
                any_alive=1
            fi
        done < "$BACKENDS_PID_FILE"
        if [[ "$any_alive" -eq 1 ]]; then
            echo "[backends] Demo backends are already running. Use './l4lb.sh backends stop' first."
            return 0
        fi
        rm -f "$BACKENDS_PID_FILE"
    fi

    if ! command -v python3 >/dev/null 2>&1; then
        echo "[backends] Error: python3 is required for demo/backend.py" >&2
        exit 1
    fi

    assert_not_symlink "$BACKENDS_PID_FILE"
    : > "$BACKENDS_PID_FILE"
    local -a specs=(
        "backend-1:19001"
        "backend-2:19002"
        "backend-3:19003"
        "backup-1:19004"
    )

    for spec in "${specs[@]}"; do
        local name="${spec%%:*}"
        local port="${spec##*:}"
        local log="$RUN_DIR/${name}.log"
        assert_not_symlink "$log"
        nohup python3 "$BACKEND_SCRIPT" --name "$name" --port "$port" >"$log" 2>&1 &
        local pid=$!
        echo "${name}:${port}:${pid}" >> "$BACKENDS_PID_FILE"
        echo "[backends] Started $name on 127.0.0.1:$port (pid $pid)"
    done
    # Wait until every backend port is actually accepting connections before returning.
    for spec in "${specs[@]}"; do
        local name="${spec%%:*}"
        local port="${spec##*:}"
        for _ in $(seq 1 50); do
            if python3 -c "import socket, sys; s=socket.create_connection(('127.0.0.1', int(sys.argv[1])), 0.1); s.close()" "$port" 2>/dev/null; then
                break
            fi
            sleep 0.05
        done
    done
}

cmd_backends_stop() {
    if [[ ! -f "$BACKENDS_PID_FILE" ]]; then
        echo "[backends] No managed backends running."
        return 0
    fi

    while IFS=: read -r name port pid; do
        if is_demo_backend_pid "${pid:-}"; then
            kill "$pid" 2>/dev/null || true
            for _ in $(seq 1 20); do
                is_demo_backend_pid "$pid" || break
                sleep 0.05
            done
            if is_demo_backend_pid "$pid"; then
                kill -9 "$pid" 2>/dev/null || true
            fi
            echo "[backends] Stopped $name (port $port, pid $pid)"
        fi
    done < "$BACKENDS_PID_FILE"

    rm -f "$BACKENDS_PID_FILE"
}

cmd_start() {
    local conf
    conf="$(resolve_config "${1:-$DEFAULT_CONF}")"

    local existing_pid
    existing_pid="$(read_pid "$PID_FILE" || true)"
    if is_l4lb_pid "${existing_pid:-}"; then
        echo "[l4lb] Already running (pid $existing_pid). Use './l4lb.sh reload' or './l4lb.sh restart'."
        return 0
    fi

    ensure_built

    echo "[l4lb] Validating config: $conf"
    "$BIN" -t -c "$conf"

    assert_not_symlink "$LOG_FILE"
    assert_not_symlink "$PID_FILE"
    assert_not_symlink "$CONF_FILE_STATE"

    nohup "$BIN" -c "$conf" >"$LOG_FILE" 2>&1 &
    local pid=$!
    echo "$pid" > "$PID_FILE"
    echo "$conf" > "$CONF_FILE_STATE"

    sleep 0.3
    if ! is_l4lb_pid "$pid"; then
        echo "[l4lb] Failed to start. Check logs: $LOG_FILE" >&2
        cat "$LOG_FILE" >&2 || true
        rm -f "$PID_FILE" "$CONF_FILE_STATE"
        exit 1
    fi

    echo "[l4lb] Started (pid $pid) with config $conf"
    echo "[l4lb] Logs: $LOG_FILE"
}

cmd_stop() {
    local pid
    pid="$(read_pid "$PID_FILE" || true)"
    if ! is_l4lb_pid "${pid:-}"; then
        echo "[l4lb] Not running."
        rm -f "$PID_FILE" "$CONF_FILE_STATE"
        return 0
    fi

    echo "[l4lb] Stopping gracefully (pid $pid)..."
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
        is_l4lb_pid "$pid" || break
        sleep 0.1
    done
    if is_l4lb_pid "$pid"; then
        echo "[l4lb] Force killing (pid $pid)"
        kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE" "$CONF_FILE_STATE"
    echo "[l4lb] Stopped."
}

cmd_reload() {
    local pid
    pid="$(read_pid "$PID_FILE" || true)"
    if ! is_l4lb_pid "${pid:-}"; then
        echo "[l4lb] Not running. Start it first with './l4lb.sh start'." >&2
        exit 1
    fi

    local conf="$DEFAULT_CONF"
    if [[ -f "$CONF_FILE_STATE" ]]; then
        conf="$(cat "$CONF_FILE_STATE")"
    fi

    "$BIN" -t -c "$conf"
    kill -HUP "$pid"
    echo "[l4lb] Sent SIGHUP hot reload to pid $pid ($conf)"
}

cmd_status() {
    local pid
    pid="$(read_pid "$PID_FILE" || true)"
    local conf="$DEFAULT_CONF"
    if [[ -f "$CONF_FILE_STATE" ]]; then
        conf="$(cat "$CONF_FILE_STATE")"
    fi

    if is_l4lb_pid "${pid:-}"; then
        echo "l4lb:     RUNNING (pid $pid, config $conf)"
    else
        echo "l4lb:     STOPPED"
    fi

    if [[ -f "$BACKENDS_PID_FILE" ]]; then
        echo "backends (local demo):"
        while IFS=: read -r name port bpid; do
            if is_demo_backend_pid "${bpid:-}"; then
                echo "  - $name (127.0.0.1:$port, pid $bpid) UP"
            else
                echo "  - $name (127.0.0.1:$port, pid $bpid) STOPPED"
            fi
        done < "$BACKENDS_PID_FILE"
    fi

    local admin_url="$ADMIN_URL"
    if [[ -f "$conf" ]]; then
        local detected
        detected="$(awk '{sub(/#.*/, ""); if ($1 == "admin_listen" && $2 != "") {gsub(/;/, "", $2); print $2; exit}}' "$conf" || true)"
        if [[ -n "$detected" ]]; then
            admin_url="http://$detected"
        fi
    fi

    if command -v curl >/dev/null 2>&1 && curl -sf --max-time 1 "$admin_url/healthz" >/dev/null 2>&1; then
        echo "admin:    OK ($admin_url/healthz)"
        if command -v python3 >/dev/null 2>&1; then
            echo "upstreams:"
            curl -sf --max-time 1 "$admin_url/upstreams" | python3 -m json.tool 2>/dev/null || true
        fi
    fi
}

cmd_logs() {
    if [[ ! -f "$LOG_FILE" ]]; then
        echo "[l4lb] No log file yet ($LOG_FILE)."
        return 0
    fi
    tail -n 50 -f "$LOG_FILE"
}

cmd_test() {
    ensure_built
    ctest --test-dir "$BUILD_DIR" --output-on-failure
}

cmd_demo() {
    ensure_built
    python3 "$ROOT/demo/run_demo.py"
}

cmd_help() {
    cat <<'EOF'
Usage: ./l4lb.sh <command> [args]

Load Balancer:
  up [config]           Build (if needed), validate config, start l4lb only, show status
  down                  Gracefully stop l4lb only (does not touch remote backends)
  build                 Configure and build Release binary (build/l4lb)
  start [config]        Validate config and start l4lb (default: config/example.conf)
  stop                  Gracefully stop l4lb (SIGTERM)
  restart [config]      Stop and start l4lb
  reload                Validate config and hot-reload l4lb (SIGHUP)
  status                Show l4lb status (+ live admin /upstreams if reachable)
  logs                  Tail l4lb log file (.run/l4lb.log)

Local Demo Backends (optional, for testing on one machine):
  backends start        Start 3 weighted demo backends + 1 backup (19001-19004)
  backends stop         Stop managed local demo backends

Verification:
  test                  Run unit & integration test suite (ctest)
  demo                  Run automated weighted RR & failover demo

Examples:
  # Production / remote backends (create config/<app>.conf from config/example.conf):
  ./l4lb.sh up config/todo_app.conf
  ./l4lb.sh reload
  ./l4lb.sh status
  ./l4lb.sh down

  # Local demo with simulated backends on the same machine:
  ./l4lb.sh backends start
  ./l4lb.sh up demo/demo.conf
  ./l4lb.sh down
  ./l4lb.sh backends stop
EOF
}

cmd_restart() {
    cmd_stop
    cmd_start "$@"
}

cmd_up() {
    cmd_start "${1:-$DEFAULT_CONF}"
    echo ""
    cmd_status
}

main() {
    local cmd="${1:-help}"
    shift || true
    case "$cmd" in
        build)      cmd_build ;;
        start)      with_lock cmd_start "$@" ;;
        stop)       with_lock cmd_stop ;;
        restart)    with_lock cmd_restart "$@" ;;
        reload)     with_lock cmd_reload ;;
        status)     cmd_status ;;
        logs)       cmd_logs ;;
        test)       cmd_test ;;
        demo)       cmd_demo ;;
        up)         with_lock cmd_up "$@" ;;
        down)       with_lock cmd_stop ;;
        backends)
            local sub="${1:-help}"
            case "$sub" in
                start) cmd_backends_start ;;
                stop)  cmd_backends_stop ;;
                *)
                    echo "Usage: ./l4lb.sh backends {start|stop}" >&2
                    exit 1
                    ;;
            esac
            ;;
        help|-h|--help) cmd_help ;;
        *)
            echo "Unknown command: $cmd" >&2
            cmd_help
            exit 1
            ;;
    esac
}

main "$@"
