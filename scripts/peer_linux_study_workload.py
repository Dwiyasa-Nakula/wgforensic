#!/usr/bin/env python3
"""Independent HTTP/DNS witness for the controlled VPN workload."""

from __future__ import annotations

import argparse
import hashlib
import http.server
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

PAYLOAD = bytes(range(256)) * 4
HTTP_PORT = 18080
DNS_PORT = 15353
TAILNET_RANGE = ipaddress.ip_network("100.64.0.0/10")


def lab_ipv4(value: str) -> str:
    address = ipaddress.IPv4Address(value)
    if value not in ("10.239.0.2", "10.240.0.1") and address not in TAILNET_RANGE:
        raise argparse.ArgumentTypeError("address must be an approved lab peer or a tailnet IPv4 address")
    return str(address)


def utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def dns_question(data: bytes) -> tuple[str, bytes] | None:
    if len(data) < 17 or data[4:6] != b"\x00\x01":
        return None
    offset = 12
    labels: list[str] = []
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(data):
            return None
        labels.append(data[offset : offset + length].decode("ascii", "replace"))
        offset += length
    if not labels or offset + 4 > len(data):
        return None
    if data[offset : offset + 4] != b"\x00\x01\x00\x01":
        return None
    return ".".join(labels), data[12 : offset + 4]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--bind-ip", type=lab_ipv4, default="10.239.0.2")
    parser.add_argument("--expect-client", type=lab_ipv4, help="Accept workload requests only from this lab client")
    args = parser.parse_args()
    root = args.output
    tunnel_ip = args.bind_ip
    if not re.fullmatch(
        r"/tmp/(?:wg-peer-(?:rehearsal-S2|linux-(?:S2|S3|S4a|S4b|S5a|S5b)|windows-wireguard-pilot)|"
        r"(?:openvpn|tailscale)-peer-windows-pilot)-\d{2,}",
        str(root),
    ):
        parser.error("output must be a new /tmp/ peer directory for the study run")
    root.mkdir(mode=0o700)
    (root / "workload.bin").write_bytes(PAYLOAD)
    payload_hash = hashlib.sha256(PAYLOAD).hexdigest()
    started = utc()
    stop_event = threading.Event()
    lock = threading.Lock()
    counts = {"http_get": 0, "dns_query": 0}
    event_file = (root / "events.jsonl").open("w", encoding="utf-8")

    def log_event(kind: str, **fields: object) -> None:
        with lock:
            counts[kind] += 1
            event_file.write(json.dumps({"time_utc": utc(), "event": kind, **fields}) + "\n")
            event_file.flush()
            os.fsync(event_file.fileno())

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if args.expect_client and self.client_address[0] != args.expect_client:
                self.send_error(403)
                return
            if self.path != "/workload.bin":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.end_headers()
            self.wfile.write(PAYLOAD)
            log_event(
                "http_get",
                source_ip=self.client_address[0],
                source_port=self.client_address[1],
                path=self.path,
                response_status=200,
                response_bytes=len(PAYLOAD),
                payload_sha256=payload_hash,
            )

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    httpd = http.server.ThreadingHTTPServer((tunnel_ip, HTTP_PORT), Handler)
    httpd.daemon_threads = True
    dns_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns_socket.bind((tunnel_ip, DNS_PORT))
    dns_socket.settimeout(0.2)

    def serve_dns() -> None:
        while not stop_event.is_set():
            try:
                request, source = dns_socket.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if args.expect_client and source[0] != args.expect_client:
                continue
            parsed = dns_question(request)
            if parsed is None:
                continue
            name, question = parsed
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(
                tunnel_ip
            )
            response = request[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1, 0, 0)
            response += question + answer
            dns_socket.sendto(response, source)
            log_event(
                "dns_query",
                source_ip=source[0],
                source_port=source[1],
                query=name,
                answer=tunnel_ip,
                response_bytes=len(response),
            )

    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    dns_thread = threading.Thread(target=serve_dns, daemon=True)
    http_thread.start()
    dns_thread.start()
    (root / "ready.json").write_text(
        json.dumps(
            {
                "time_utc": started,
                "bind_ip": tunnel_ip,
                "http_port": HTTP_PORT,
                "dns_port": DNS_PORT,
                "workload_bytes": len(PAYLOAD),
                "workload_sha256": payload_hash,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    try:
        while not stop_event.is_set() and not (root / "stop").exists():
            time.sleep(0.2)
    finally:
        stop_event.set()
        httpd.shutdown()
        httpd.server_close()
        dns_socket.close()
        http_thread.join(timeout=2)
        dns_thread.join(timeout=2)
        event_file.close()
        (root / "summary.json").write_text(
            json.dumps(
                {
                    "start_utc": started,
                    "end_utc": utc(),
                    "bind_ip": tunnel_ip,
                    "http_port": HTTP_PORT,
                    "dns_port": DNS_PORT,
                    "workload_bytes": len(PAYLOAD),
                    "workload_sha256": payload_hash,
                    "counts": counts,
                    "note": "Independent peer-side application ground truth.",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
