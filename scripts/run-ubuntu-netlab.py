#!/usr/bin/env python3
"""Create an isolated WireGuard client/peer pilot in temporary Linux netns.

Requires root, iproute2, WireGuard tools, Python 3, and kernel WireGuard support.
It creates only uniquely named network namespaces and a veth pair, then removes
them on exit. Original VM WireGuard settings and host networking are untouched.
The output contains synthetic public-key configs, packet capture and ground truth.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import http.server
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

OUTER_CLIENT = "172.31.254.1"
OUTER_SERVER = "172.31.254.2"
INNER_CLIENT = "10.239.0.1"
INNER_SERVER = "10.239.0.2"
WG_CLIENT_PORT = "51821"
WG_SERVER_PORT = "51820"
HTTP_PORT = "18080"
DNS_PORT = "15353"


def utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def run(*args: str, input_text: str | None = None, timeout: int = 20) -> str:
    result = subprocess.run(args, input=input_text, text=True, capture_output=True, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"{' '.join(args)} failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout.strip()


def in_ns(namespace: str, *command: str) -> str:
    return run("ip", "netns", "exec", namespace, *command)


def wait_ready(path: Path, process: subprocess.Popen, seconds: int = 10) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            raise RuntimeError(f"worker exited before ready: {path.name} ({process.returncode})")
        time.sleep(0.1)
    raise RuntimeError(f"worker did not become ready: {path.name}")


def capture_worker(iface: str, capture: Path, ready: Path, stop: Path) -> int:
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    sock.bind((iface, 0))
    sock.settimeout(0.2)
    with capture.open("wb") as fh:
        fh.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
        ready.touch()
        while not stop.exists():
            try:
                frame = sock.recv(65535)
            except socket.timeout:
                continue
            seconds, nanos = divmod(time.time_ns(), 1_000_000_000)
            fh.write(struct.pack("<IIII", seconds, nanos, len(frame), len(frame)))
            fh.write(frame)
            fh.flush()
    sock.close()
    return 0


def http_worker(root: Path, ready: Path) -> int:
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(root))
    server = http.server.ThreadingHTTPServer((INNER_SERVER, int(HTTP_PORT)), handler)
    ready.touch()
    server.serve_forever()
    return 0


def dns_worker(ready: Path, log: Path, stop: Path) -> int:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((INNER_SERVER, int(DNS_PORT)))
    server.settimeout(0.2)
    ready.touch()
    with log.open("w", encoding="utf-8") as fh:
        while not stop.exists():
            try:
                query, sender = server.recvfrom(2048)
            except socket.timeout:
                continue
            if len(query) < 17 or query[4:6] != b"\x00\x01":
                continue
            offset = 12
            labels = []
            while offset < len(query):
                length = query[offset]
                offset += 1
                if length == 0:
                    break
                if length > 63 or offset + length > len(query):
                    labels = []
                    break
                labels.append(query[offset:offset + length].decode("ascii", "replace"))
                offset += length
            if not labels or offset + 4 > len(query):
                continue
            question = query[12:offset + 4]
            header = query[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1, 0, 0)
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(INNER_SERVER)
            server.sendto(header + question + answer, sender)
            fh.write(json.dumps({"time_utc": utc(), "query": ".".join(labels), "sender": sender[0]}) + "\n")
            fh.flush()
    server.close()
    return 0


def dns_client() -> int:
    name = b"\x05pilot\x04test\x00"
    query = b"\x12\x34\x01\x00" + struct.pack("!HHHH", 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.sendto(query, (INNER_SERVER, int(DNS_PORT)))
        response, _ = client.recvfrom(2048)
    if response[:2] != query[:2] or response[-4:] != socket.inet_aton(INNER_SERVER):
        raise RuntimeError("DNS pilot response did not match the expected server")
    print(json.dumps({"query": "pilot.test", "answer": INNER_SERVER, "response_bytes": len(response)}))
    return 0


def handshake_probe() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.sendto(b"wgforensic-lab-handshake-probe", (INNER_SERVER, 9))
    probe.close()
    return 0


def http_client() -> int:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"http://{INNER_SERVER}:{HTTP_PORT}/workload.bin", timeout=10) as response:
        content = response.read()
    print(json.dumps({"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}))
    return 0


def latest_handshake(namespace: str) -> int:
    output = in_ns(namespace, "wg", "show", "wg0", "latest-handshakes")
    values = [int(line.split("\t")[-1]) for line in output.splitlines() if line.strip()]
    return max(values, default=0)


def put_keys(temp: Path) -> tuple[Path, Path, str, str]:
    client_key = run("wg", "genkey")
    server_key = run("wg", "genkey")
    client_public = run("wg", "pubkey", input_text=client_key + "\n")
    server_public = run("wg", "pubkey", input_text=server_key + "\n")
    c_path, s_path = temp / "client.key", temp / "server.key"
    c_path.write_text(client_key + "\n", encoding="ascii")
    s_path.write_text(server_key + "\n", encoding="ascii")
    os.chmod(c_path, 0o600)
    os.chmod(s_path, 0o600)
    return c_path, s_path, client_public, server_public


def write_public_config(output: Path, client_public: str, server_public: str) -> None:
    conf = output / "evidence" / "etc" / "wireguard" / "wg-lab.conf"
    conf.parent.mkdir(parents=True, exist_ok=True)
    conf.write_text("[Interface]\n" f"PublicKey = {client_public}\n" f"Address = {INNER_CLIENT}/32\n"
                    "[Peer]\n" f"PublicKey = {server_public}\n"
                    f"AllowedIPs = {INNER_SERVER}/32\nEndpoint = {OUTER_SERVER}:{WG_SERVER_PORT}\n", encoding="ascii")


def chown_output(output: Path) -> None:
    if not os.environ.get("SUDO_UID"):
        return
    uid, gid = int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", "0"))
    for current, directories, files in os.walk(output):
        for path in [current] + [os.path.join(current, name) for name in directories + files]:
            try:
                os.chown(path, uid, gid)
            except OSError:
                pass


def main(output: Path, hold_seconds: int = 0) -> int:
    if os.geteuid() != 0:
        raise RuntimeError("run this network-namespace pilot with sudo")
    for binary in ("ip", "wg"):
        if shutil.which(binary) is None:
            raise RuntimeError(f"required command is missing: {binary}")
    if output.exists():
        raise RuntimeError(f"output already exists: {output}")
    output.mkdir(parents=True)
    os.chmod(output, 0o700)
    token = secrets.token_hex(4)
    c_ns, s_ns = f"wf-c-{token}", f"wf-s-{token}"
    c_veth, s_veth = f"wfc{token}", f"wfs{token}"
    namespaces: list[str] = []
    veth_created = False
    workers: list[subprocess.Popen] = []
    handles = []
    truth: dict = {"run_id": token, "created_utc": utc(), "status": "running", "scenario": ["S1-pilot", "S2-pilot"],
                   "topology": {"client_namespace": c_ns, "server_namespace": s_ns,
                                "outer_client": OUTER_CLIENT, "outer_server": OUTER_SERVER,
                                "inner_client": INNER_CLIENT, "inner_server": INNER_SERVER},
                   "events": [], "limitations": ["Ephemeral namespaces: no disk-image or lifecycle-persistence result"]}

    def event(event_type: str, **data) -> None:
        truth["events"].append({"event": event_type, "time_utc": utc(), **data})

    def worker(namespace: str, mode: str, *args: str) -> subprocess.Popen:
        log = (output / f"{mode}.log").open("w", encoding="utf-8")
        handles.append(log)
        process = subprocess.Popen(["ip", "netns", "exec", namespace, sys.executable,
                                    str(Path(__file__).resolve()), mode, *args], stdout=log, stderr=subprocess.STDOUT)
        workers.append(process)
        return process

    try:
        with tempfile.TemporaryDirectory(prefix="wgforensic-netlab-") as temporary:
            temp = Path(temporary)
            client_key, server_key, client_public, server_public = put_keys(temp)
            truth["client_public_key"] = client_public
            truth["server_public_key"] = server_public
            write_public_config(output, client_public, server_public)

            run("ip", "netns", "add", c_ns)
            namespaces.append(c_ns)
            run("ip", "netns", "add", s_ns)
            namespaces.append(s_ns)
            run("ip", "link", "add", c_veth, "type", "veth", "peer", "name", s_veth)
            veth_created = True
            run("ip", "link", "set", c_veth, "netns", c_ns)
            run("ip", "link", "set", s_veth, "netns", s_ns)
            for namespace, iface, address in ((c_ns, c_veth, OUTER_CLIENT), (s_ns, s_veth, OUTER_SERVER)):
                in_ns(namespace, "ip", "link", "set", "lo", "up")
                in_ns(namespace, "ip", "addr", "add", f"{address}/30", "dev", iface)
                in_ns(namespace, "ip", "link", "set", iface, "up")

            ready, stop = temp / "capture.ready", temp / "capture.stop"
            capture = output / "traffic.pcap"
            capture_process = worker(c_ns, "_capture", c_veth, str(capture), str(ready), str(stop))
            wait_ready(ready, capture_process)

            in_ns(s_ns, "ip", "link", "add", "wg0", "type", "wireguard")
            in_ns(c_ns, "ip", "link", "add", "wg0", "type", "wireguard")
            in_ns(s_ns, "wg", "set", "wg0", "private-key", str(server_key), "listen-port", WG_SERVER_PORT,
                  "peer", client_public, "allowed-ips", f"{INNER_CLIENT}/32", "endpoint", f"{OUTER_CLIENT}:{WG_CLIENT_PORT}")
            in_ns(c_ns, "wg", "set", "wg0", "private-key", str(client_key), "listen-port", WG_CLIENT_PORT,
                  "peer", server_public, "allowed-ips", f"{INNER_SERVER}/32", "endpoint", f"{OUTER_SERVER}:{WG_SERVER_PORT}",
                  "persistent-keepalive", "1")
            # Bring the responder up first so a keepalive cannot race its startup.
            for namespace, inner, peer in ((s_ns, INNER_SERVER, INNER_CLIENT), (c_ns, INNER_CLIENT, INNER_SERVER)):
                in_ns(namespace, "ip", "addr", "add", f"{inner}/32", "dev", "wg0")
                in_ns(namespace, "ip", "link", "set", "wg0", "up")
                in_ns(namespace, "ip", "route", "add", f"{peer}/32", "dev", "wg0")
            event("tunnel_interfaces_up")

            deadline = time.monotonic() + 7
            c_handshake = s_handshake = 0
            while time.monotonic() < deadline:
                c_handshake = latest_handshake(c_ns)
                s_handshake = latest_handshake(s_ns)
                if c_handshake and s_handshake:
                    break
                time.sleep(0.25)
            if not (c_handshake and s_handshake):
                in_ns(c_ns, sys.executable, str(Path(__file__).resolve()), "_probe")
                event("controlled_handshake_probe_sent", target=INNER_SERVER)
                deadline = time.monotonic() + 7
                while time.monotonic() < deadline:
                    c_handshake = latest_handshake(c_ns)
                    s_handshake = latest_handshake(s_ns)
                    if c_handshake and s_handshake:
                        break
                    time.sleep(0.25)
            if not (c_handshake and s_handshake):
                raise RuntimeError("no endpoint-confirmed handshake after keepalive and controlled probe")
            event("handshake_confirmed_by_both_endpoints", client_unix_seconds=c_handshake,
                  server_unix_seconds=s_handshake)
            in_ns(c_ns, "wg", "set", "wg0", "peer", server_public, "persistent-keepalive", "0")

            workload = bytes(range(256)) * 4
            workload_path = output / "workload.bin"
            workload_path.write_bytes(workload)
            expected_sha = hashlib.sha256(workload).hexdigest()
            http_ready, dns_ready, dns_stop = temp / "http.ready", temp / "dns.ready", temp / "dns.stop"
            http_process = worker(s_ns, "_http", str(output), str(http_ready))
            dns_process = worker(s_ns, "_dns", str(dns_ready), str(output / "dns-events.jsonl"), str(dns_stop))
            wait_ready(http_ready, http_process)
            wait_ready(dns_ready, dns_process)

            event("http_file_request_started", url=f"http://{INNER_SERVER}:{HTTP_PORT}/workload.bin")
            http_result = json.loads(in_ns(c_ns, sys.executable, str(Path(__file__).resolve()), "_http_client"))
            if http_result["sha256"] != expected_sha or http_result["bytes"] != len(workload):
                raise RuntimeError("HTTP/file transfer did not match expected lab payload")
            event("http_file_transfer_completed", **http_result)

            event("dns_query_started", query_name="pilot.test")
            dns_result = json.loads(in_ns(c_ns, sys.executable, str(Path(__file__).resolve()), "_dns_client"))
            event("dns_response_received", **dns_result)
            dns_stop.touch()
            dns_process.wait(timeout=5)

            truth["client_transfer"] = in_ns(c_ns, "wg", "show", "wg0", "transfer")
            truth["server_transfer"] = in_ns(s_ns, "wg", "show", "wg0", "transfer")
            event("pilot_traffic_complete")
            if hold_seconds:
                event("memory_capture_window_open", hold_seconds=hold_seconds)
                print(f"MEMORY_CAPTURE_WINDOW_OPEN {hold_seconds} seconds; capture VM core now", flush=True)
                time.sleep(hold_seconds)
                event("memory_capture_window_closed")
            time.sleep(1)
            stop.touch()
            capture_process.wait(timeout=5)
            if capture.stat().st_size <= 24:
                raise RuntimeError("capture contains no frames")
            truth["capture_sha256"] = hashlib.sha256(capture.read_bytes()).hexdigest()
            truth["capture_size"] = capture.stat().st_size
            truth["status"] = "complete"
    except Exception as exc:
        truth["status"] = "failed"
        truth["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        for process in workers:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
        for handle in handles:
            handle.close()
        for namespace in reversed(namespaces):
            subprocess.run(["ip", "netns", "del", namespace], capture_output=True, text=True, check=False)
        if veth_created:
            for iface in (c_veth, s_veth):
                subprocess.run(["ip", "link", "del", "dev", iface], capture_output=True, text=True, check=False)
        (output / "ground-truth.json").write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
        chown_output(output)
    print(f"Network pilot {truth['status']}: {output}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1].startswith("_"):
        mode = sys.argv[1]
        if mode == "_capture":
            raise SystemExit(capture_worker(sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]), Path(sys.argv[5])))
        if mode == "_http":
            raise SystemExit(http_worker(Path(sys.argv[2]), Path(sys.argv[3])))
        if mode == "_dns":
            raise SystemExit(dns_worker(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])))
        if mode == "_http_client":
            raise SystemExit(http_client())
        if mode == "_dns_client":
            raise SystemExit(dns_client())
        if mode == "_probe":
            raise SystemExit(handshake_probe())
        raise SystemExit(f"unknown worker mode: {mode}")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", help="new output folder for this isolated pilot")
    parser.add_argument("--hold-seconds", type=int, default=0,
                        help="keep the synthetic tunnel active for host-side memory capture (0-600 seconds)")
    args = parser.parse_args()
    if not 0 <= args.hold_seconds <= 600:
        parser.error("--hold-seconds must be between 0 and 600")
    try:
        raise SystemExit(main(Path(args.output).resolve(), args.hold_seconds))
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"wgforensic netlab: {exc}", file=sys.stderr)
        raise SystemExit(2)
