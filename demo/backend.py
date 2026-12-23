#!/usr/bin/env python3
"""Simple TCP backend server for demonstrating l4lb."""

import argparse
import signal
import socket
import sys
import threading
import time


def handle_client(conn: socket.socket, name: str, port: int, delay_ms: float, counter: list[int], lock: threading.Lock) -> None:
    try:
        conn.settimeout(5.0)
        data = conn.recv(4096)
        if not data:
            return
        # Respond to l4lb active health checks without inflating request counts.
        if data.startswith(b"PING"):
            conn.sendall(b"PONG\r\n")
            return
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)
        with lock:
            counter[0] += 1
            req_num = counter[0]
        reply = f"backend={name} port={port} req={req_num}\n"
        conn.sendall(reply.encode("utf-8"))
    except OSError:
        pass
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Simple TCP backend for l4lb demo")
    parser.add_argument("--name", required=True, help="Backend identifier")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, required=True, help="Bind port")
    parser.add_argument("--delay-ms", type=float, default=0.0, help="Simulated work delay in ms")
    args = parser.parse_args()

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    sock.listen(512)
    sock.settimeout(0.2)

    counter = [0]
    lock = threading.Lock()
    print(f"[{args.name}] listening on {args.host}:{args.port}", flush=True)

    try:
        while not stop_event.is_set():
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=handle_client,
                args=(conn, args.name, args.port, args.delay_ms, counter, lock),
                daemon=True,
            )
            t.start()
    finally:
        sock.close()
        print(f"[{args.name}] stopped (served {counter[0]} requests)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
