#!/usr/bin/env python3
"""Xray VLESS+WS behind a tiny HTTP front, for language-detected PaaS.

Downloads the pinned Xray release at startup, renders config from env
(UUID required, WS_PATH default /vless, PORT platform-assigned), runs
Xray on 127.0.0.1:10000 and fronts it on $PORT: plain HTTP gets 200
(health checks), WebSocket upgrades on WS_PATH are piped to Xray.
TLS is terminated by the platform edge.
"""
import json
import os
import select
import socket
import subprocess
import sys
import threading
import urllib.request
import zipfile

XRAY_VERSION = os.environ.get("XRAY_VERSION", "26.10.31")
PORT = int(os.environ.get("PORT", "8080"))
WS_PATH = os.environ.get("WS_PATH", "/vless").strip() or "/vless"
UUID = os.environ.get("UUID", "").strip()
BUF = 65536


def ensure_xray():
    path = "/tmp/xray-bin/xray"
    if os.path.exists(path):
        return path
    os.makedirs("/tmp/xray-bin", exist_ok=True)
    url = (
        "https://github.com/XTLS/Xray-core/releases/download/"
        f"v{XRAY_VERSION}/Xray-linux-64.zip"
    )
    print(f"downloading {url}", flush=True)
    urllib.request.urlretrieve(url, "/tmp/xray.zip")
    with zipfile.ZipFile("/tmp/xray.zip") as z:
        z.extract("xray", "/tmp/xray-bin")
    os.chmod(path, 0o755)
    return path


def start_xray():
    if not UUID:
        sys.exit("UUID env var is required")
    config = {
        "log": {"loglevel": os.environ.get("LOGLEVEL", "warning")},
        "inbounds": [
            {
                "port": 10000,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID, "flow": ""}],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "ws",
                    "security": "none",
                    "wsSettings": {"path": WS_PATH},
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "blocked"},
        ],
    }
    with open("/tmp/xray-config.json", "w", encoding="utf-8") as f:
        json.dump(config, f)
    proc = subprocess.Popen([ensure_xray(), "run", "-config", "/tmp/xray-config.json"])
    print(f"xray started pid={proc.pid}", flush=True)
    return proc


def pipe(src, dst, stop):
    try:
        while not stop.is_set():
            r, _, _ = select.select([src], [], [], 30)
            if not r:
                continue
            data = src.recv(BUF)
            if not data:
                break
            dst.sendall(data)
    except (OSError, ValueError):
        pass
    finally:
        stop.set()
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(conn):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(BUF)
            if not chunk:
                return
            buf += chunk
            if len(buf) > 65536:
                return
        head, _, rest = buf.partition(b"\r\n\r\n")
        head += b"\r\n\r\n"
        lines = head.decode("iso-8859-1").split("\r\n")
        method, target, _v = lines[0].split(" ", 2)
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        is_ws = (
            method.upper() == "GET"
            and target.split("?", 1)[0] == WS_PATH
            and headers.get("upgrade", "").lower() == "websocket"
            and "upgrade" in headers.get("connection", "").lower()
        )
        if not is_ws:
            body = b"ok\n"
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            return
        upstream = socket.create_connection(("127.0.0.1", 10000), timeout=10)
        upstream.sendall(head + rest)
        stop = threading.Event()
        t = threading.Thread(target=pipe, args=(conn, upstream, stop), daemon=True)
        t.start()
        pipe(upstream, conn, stop)
        t.join(timeout=5)
        upstream.close()
    except (OSError, ValueError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    start_xray()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(128)
    print(f"front listening on 0.0.0.0:{PORT}, ws {WS_PATH}", flush=True)
    while True:
        conn, _addr = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
