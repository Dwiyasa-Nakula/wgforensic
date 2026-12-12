"""Read-only WireGuard observations from classic PCAP and PCAPNG captures.

This parser handles unfragmented UDP over IPv4/IPv6 in Ethernet, raw-IP and
Linux cooked captures. It deliberately reports packet observations, not peer
authentication or decrypted application activity.
"""

from __future__ import annotations

import ipaddress
import os
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator

from .evidence import sha256_file
from .model import ACTIVITY, CONTEXT, HANDSHAKE, POSSIBLE, PROBABLE, Case, EvidenceItem, Finding
from .wgcrypto import Mac1Matcher

MAX_FRAME = 4 * 1024 * 1024
MAX_BLOCK = 16 * 1024 * 1024
MAX_PACKETS = 2_000_000


class CaptureError(ValueError):
    pass


@dataclass
class Packet:
    number: int
    timestamp: datetime | None
    source: str
    destination: str
    source_port: int
    destination_port: int
    udp: bytes


def _udp(frame: bytes, link_type: int, number: int, timestamp: datetime | None) -> Packet | None:
    if link_type == 1:  # Ethernet
        if len(frame) < 14:
            return None
        kind = int.from_bytes(frame[12:14], "big")
        off = 14
        while kind in (0x8100, 0x88A8, 0x9100):
            if len(frame) < off + 4:
                return None
            kind = int.from_bytes(frame[off + 2:off + 4], "big")
            off += 4
        if kind not in (0x0800, 0x86DD):
            return None
    elif link_type == 101:  # Raw IP
        off = 0
    elif link_type == 113:  # Linux cooked v1
        if len(frame) < 16:
            return None
        off = 16
    elif link_type == 276:  # Linux cooked v2
        if len(frame) < 20:
            return None
        off = 20
    else:
        return None
    if len(frame) <= off:
        return None
    version = frame[off] >> 4
    if version == 4:
        if len(frame) < off + 20:
            return None
        ihl = (frame[off] & 15) * 4
        total = int.from_bytes(frame[off + 2:off + 4], "big")
        flags_fragment = int.from_bytes(frame[off + 6:off + 8], "big")
        if ihl < 20 or len(frame) < off + ihl or total < ihl + 8 or frame[off + 9] != 17:
            return None
        if flags_fragment & 0x3FFF:  # Fragment offset or more-fragments flag.
            return None
        src = str(ipaddress.IPv4Address(frame[off + 12:off + 16]))
        dst = str(ipaddress.IPv4Address(frame[off + 16:off + 20]))
        end = min(len(frame), off + total)
        off += ihl
    elif version == 6:
        if len(frame) < off + 40:
            return None
        payload_length = int.from_bytes(frame[off + 4:off + 6], "big")
        next_header = frame[off + 6]
        src = str(ipaddress.IPv6Address(frame[off + 8:off + 24]))
        dst = str(ipaddress.IPv6Address(frame[off + 24:off + 40]))
        end = min(len(frame), off + 40 + payload_length)
        off += 40
        for _ in range(8):
            if next_header == 17:
                break
            if next_header not in (0, 43, 60) or off + 2 > end:
                return None
            extension_size = (frame[off + 1] + 1) * 8
            next_header = frame[off]
            off += extension_size
            if off > end:
                return None
        if next_header != 17:
            return None
    else:
        return None
    if off + 8 > end:
        return None
    sport, dport, length = struct.unpack_from("!HHH", frame, off)
    if length < 8 or off + length > end:
        return None
    return Packet(number, timestamp, src, dst, sport, dport, frame[off + 8:off + length])


def _classic(fh) -> Iterator[Packet]:
    header = fh.read(24)
    if len(header) != 24:
        raise CaptureError("truncated PCAP header")
    magic = header[:4]
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
        b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
        b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
        b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    }
    if magic not in formats:
        raise CaptureError("unsupported PCAP byte order or timestamp format")
    byte_order, resolution = formats[magic]
    link_type = struct.unpack_from(byte_order + "I", header, 20)[0]
    for number in range(1, MAX_PACKETS + 1):
        record = fh.read(16)
        if not record:
            return
        if len(record) != 16:
            raise CaptureError(f"truncated PCAP packet header at packet {number}")
        sec, fraction, included, _original = struct.unpack(byte_order + "IIII", record)
        if included > MAX_FRAME:
            raise CaptureError(f"PCAP packet {number} exceeds {MAX_FRAME} bytes")
        frame = fh.read(included)
        if len(frame) != included:
            raise CaptureError(f"truncated PCAP packet {number}")
        try:
            timestamp = datetime.fromtimestamp(sec + fraction / resolution, timezone.utc)
        except (ValueError, OverflowError, OSError):
            timestamp = None
        packet = _udp(frame, link_type, number, timestamp)
        if packet:
            yield packet
    if fh.read(1):
        raise CaptureError(f"capture exceeds {MAX_PACKETS} packet limit")


def _options(data: bytes, byte_order: str) -> dict[int, bytes]:
    values: dict[int, bytes] = {}
    off = 0
    while off + 4 <= len(data):
        code, length = struct.unpack_from(byte_order + "HH", data, off)
        off += 4
        if code == 0:
            break
        if off + length > len(data):
            raise CaptureError("truncated PCAPNG option")
        values[code] = data[off:off + length]
        off += (length + 3) & ~3
    return values


def _pcapng(fh) -> Iterator[Packet]:
    byte_order: str | None = None
    interfaces: list[tuple[int, float, int]] = []
    number = 0
    while True:
        head = fh.read(8)
        if not head:
            return
        if len(head) != 8:
            raise CaptureError("truncated PCAPNG block header")
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            bom = fh.read(4)
            if bom == b"\x4d\x3c\x2b\x1a":
                byte_order = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                byte_order = ">"
            else:
                raise CaptureError("invalid PCAPNG byte-order marker")
            length = struct.unpack(byte_order + "I", head[4:8])[0]
            if length < 28 or length > MAX_BLOCK:
                raise CaptureError("invalid PCAPNG section length")
            tail = fh.read(length - 12)
            if len(tail) != length - 12 or struct.unpack(byte_order + "I", tail[-4:])[0] != length:
                raise CaptureError("truncated PCAPNG section")
            interfaces = []
            continue
        if byte_order is None:
            raise CaptureError("PCAPNG section header is missing")
        kind, length = struct.unpack(byte_order + "II", head)
        if length < 12 or length > MAX_BLOCK or length % 4:
            raise CaptureError("invalid PCAPNG block length")
        block = fh.read(length - 8)
        if len(block) != length - 8 or struct.unpack(byte_order + "I", block[-4:])[0] != length:
            raise CaptureError("truncated PCAPNG block")
        body = block[:-4]
        if kind == 1:  # Interface Description Block
            if len(body) < 8:
                raise CaptureError("truncated PCAPNG interface")
            link_type = struct.unpack_from(byte_order + "H", body)[0]
            opts = _options(body[8:], byte_order)
            value = opts.get(9, b"\x06")[:1]
            exp = value[0] if value else 6
            resolution = float(2 ** -(exp & 127) if exp & 128 else 10 ** -exp)
            offset = struct.unpack(byte_order + "q", opts[14])[0] if len(opts.get(14, b"")) == 8 else 0
            interfaces.append((link_type, resolution, offset))
        elif kind == 6:  # Enhanced Packet Block
            if len(body) < 20:
                raise CaptureError("truncated PCAPNG enhanced packet")
            iface, high, low, included, _original = struct.unpack_from(byte_order + "IIIII", body)
            if iface >= len(interfaces) or included > MAX_FRAME or 20 + included > len(body):
                raise CaptureError("invalid PCAPNG packet or interface")
            number += 1
            if number > MAX_PACKETS:
                raise CaptureError(f"capture exceeds {MAX_PACKETS} packet limit")
            link_type, resolution, offset = interfaces[iface]
            ticks = (high << 32) | low
            try:
                timestamp = datetime.fromtimestamp(ticks * resolution + offset, timezone.utc)
            except (ValueError, OverflowError, OSError):
                timestamp = None
            packet = _udp(body[20:20 + included], link_type, number, timestamp)
            if packet:
                yield packet


def iter_udp(path: str) -> Iterator[Packet]:
    with open(path, "rb") as fh:
        signature = fh.read(4)
        fh.seek(0)
        if signature == b"\x0a\x0d\x0d\x0a":
            yield from _pcapng(fh)
        else:
            yield from _classic(fh)


def _wireguard(payload: bytes) -> tuple[str, dict] | None:
    if len(payload) < 4 or payload[1:4] != b"\x00\x00\x00":
        return None
    kind = payload[0]
    if kind == 1 and len(payload) == 148:
        return "initiation", {"sender_index": int.from_bytes(payload[4:8], "little")}
    if kind == 2 and len(payload) == 92:
        return "response", {"sender_index": int.from_bytes(payload[4:8], "little"),
                            "receiver_index": int.from_bytes(payload[8:12], "little")}
    if kind == 3 and len(payload) == 64:
        return "cookie", {"receiver_index": int.from_bytes(payload[4:8], "little")}
    if kind == 4 and len(payload) >= 32 and (len(payload) - 32) % 16 == 0:
        return ("keepalive" if len(payload) == 32 else "transport"), {
            "receiver_index": int.from_bytes(payload[4:8], "little"),
            "counter": int.from_bytes(payload[8:16], "little"),
        }
    return None


def collect_pcap(case: Case, path: str) -> None:
    """Add conservative packet observations and candidate-key correlations."""
    path = os.path.abspath(path)
    digest = sha256_file(path)
    case.evidence.append(EvidenceItem("pcap", path, digest, os.path.getsize(path)))
    matcher = Mac1Matcher(list(case.peers))
    pending: dict[tuple[str, str, int], tuple[int, str | None, datetime | None]] = {}
    sender_indices: dict[tuple[str, str, int], list[tuple[int, datetime | None]]] = {}
    transports: dict[tuple[str, int, str, int, str, int], dict] = {}
    skipped_transports = 0
    count = 0
    for packet in iter_udp(path):
        parsed = _wireguard(packet.udp)
        if parsed is None:
            continue
        count += 1
        kind, fields = parsed
        fields.update({"source_ip": packet.source, "destination_ip": packet.destination,
                       "source_port": packet.source_port, "destination_port": packet.destination_port,
                       "packet_bytes": len(packet.udp)})
        locator = f"packet {packet.number}"
        if kind in ("transport", "keepalive"):
            previous = sender_indices.get((packet.destination, packet.source, fields["receiver_index"]), [])
            matched_sender_index = any(
                sent_number < packet.number and
                (sent_time is None or packet.timestamp is None or
                 0 <= (packet.timestamp - sent_time).total_seconds() <= 600)
                for sent_number, sent_time in previous
            )
            if not matched_sender_index:
                skipped_transports += 1
                continue
            flow = (packet.source, packet.source_port, packet.destination, packet.destination_port,
                    kind, fields["receiver_index"])
            entry = transports.setdefault(flow, {"first": packet.timestamp, "last": packet.timestamp,
                                                  "first_packet": packet.number, "count": 0, "bytes": 0})
            entry["count"] += 1
            entry["bytes"] += len(packet.udp)
            entry["last"] = packet.timestamp
            continue
        matched = matcher.match(packet.udp) if kind in ("initiation", "response") else None
        if matched:
            fields["candidate_receiver_public_key"] = matched
            fields["mac1_matches_candidate_key"] = True
        if kind == "initiation":
            sender_indices.setdefault((packet.source, packet.destination, fields["sender_index"]), []).append(
                (packet.number, packet.timestamp))
            pending[(packet.source, packet.destination, fields["sender_index"])] = (
                packet.number, matched, packet.timestamp)
            title = "WireGuard handshake initiation observed"
            level = HANDSHAKE
        elif kind == "response":
            sender_indices.setdefault((packet.source, packet.destination, fields["sender_index"]), []).append(
                (packet.number, packet.timestamp))
            prior = pending.get((packet.destination, packet.source, fields["receiver_index"]))
            if prior and prior[0] < packet.number and (
                prior[2] is None or packet.timestamp is None or
                0 <= (packet.timestamp - prior[2]).total_seconds() <= 300
            ):
                fields["correlated_initiation_packet"] = prior[0]
                case.correlations.append({"type": "initiation_response_observed", "initiation_packet": prior[0],
                                          "response_packet": packet.number,
                                          "initiator_candidate_receiver_public_key": prior[1],
                                          "responder_candidate_receiver_public_key": matched,
                                          "authentication_proven": False})
            title = "WireGuard handshake response observed"
            level = HANDSHAKE
        else:
            title = "WireGuard cookie reply observed"
            level = CONTEXT
        title += f" (outer {packet.source}:{packet.source_port} -> {packet.destination}:{packet.destination_port})"
        case.add(Finding("network", title, level, PROBABLE, path, "PCAP protocol structure parser",
                         description="Packet observation; MAC1 or packet structure alone does not prove peer authentication.",
                         locator=locator, timestamp=packet.timestamp, timestamp_note="capture timestamp (UTC)" if packet.timestamp else "capture time unavailable",
                         data=fields, source_sha256=digest), event=f"wg_{kind}")
    for flow, info in transports.items():
        src, sport, dst, dport, kind, receiver_index = flow
        case.add(Finding("network", f"WireGuard {kind} packets observed (outer {src}:{sport} -> {dst}:{dport})", ACTIVITY if kind == "transport" else CONTEXT,
                         POSSIBLE if kind == "transport" else PROBABLE, path, "PCAP protocol structure parser",
                         description=f"{info['count']} packet(s), {info['bytes']} UDP payload bytes; encrypted contents are unknown.",
                         locator=f"packet {info['first_packet']}", timestamp=info["first"],
                         timestamp_note="first capture timestamp (UTC)" if info["first"] else "capture time unavailable",
                         data={"source_ip": src, "source_port": sport, "destination_ip": dst,
                               "destination_port": dport, "receiver_index": receiver_index,
                               "count": info["count"], "udp_payload_bytes": info["bytes"],
                               "last_timestamp": info["last"].isoformat() if info["last"] else None},
                         source_sha256=digest), event=f"wg_{kind}")
    if skipped_transports:
        case.warn(f"{skipped_transports} transport-shaped UDP packet(s) lacked a matching handshake sender index and were not classified as tunnel activity.")
    if count == 0:
        case.warn("No structurally valid WireGuard UDP messages found; this does not establish absence of WireGuard activity.")
