"""Authenticate transport from the saved Windows WireGuard memory follow-up.

Only the two recorded sessions with traffic in the nominal dump window are
examined. Keys and decrypted bytes stay in memory. The output records counts
and checksum results for the synthetic ICMP workload.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import runpy
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUN = "windows-wireguard-memory-20261126-011914"
OUT = ROOT / "results" / RUN
CORE = ROOT / "vm-data" / RUN / "windows-vmcore.elf"
PCAP = OUT / "outer.pcap"
WINDOW = 1536
CHUNK = 8 * 1024 * 1024
WINDOWS_OUTER = "192.168.56.104"
PEER_OUTER = "192.168.56.105"
ICMP_ENDPOINTS = {
    (WINDOWS_OUTER, PEER_OUTER): (b"\x0a\xef\x00\x01", b"\x0a\xef\x00\x02", 8),
    (PEER_OUTER, WINDOWS_OUTER): (b"\x0a\xef\x00\x02", b"\x0a\xef\x00\x01", 0),
}


def read_record(path: Path) -> dict:
    raw = path.read_bytes()
    encoding = "utf-16" if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else "utf-8-sig"
    return json.loads(raw.decode(encoding))


def checksum_valid(data: bytes) -> bool:
    if len(data) % 2:
        data += b"\0"
    total = sum(value for value, in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def validate_ping(packet: bytes, direction: tuple[str, str]) -> tuple[bytes, int] | None:
    if len(packet) < 28 or packet[0] >> 4 != 4 or packet[9] != 1:
        return None
    header_length = (packet[0] & 15) * 4
    total_length = int.from_bytes(packet[2:4], "big")
    if header_length < 20 or total_length != header_length + 40 or total_length > len(packet):
        return None
    source, destination, icmp_type = ICMP_ENDPOINTS[direction]
    icmp = packet[header_length:total_length]
    if (packet[12:20] != source + destination or icmp[:2] != bytes([icmp_type, 0])
            or not checksum_valid(packet[:header_length]) or not checksum_valid(icmp)):
        return None
    return icmp[4:], icmp_type


def main() -> None:
    output = OUT / "windows-transport-validation.json"
    if output.exists():
        raise FileExistsError(output)
    sys.path[:0] = [str(ROOT / ".analysis-tools/windows-offline"), str(ROOT / "wgforensic")]
    from Crypto.Cipher import ChaCha20_Poly1305
    from wgforensic.pcap import _classic

    manifest = read_record(CORE.with_name("manifest.json"))
    evidence = read_record(OUT / "verification.json")
    inventory = read_record(OUT / "packet-session-inventory.json")
    pcap_hash = hashlib.sha256(PCAP.read_bytes()).hexdigest()
    if pcap_hash != inventory["pcap_sha256"] or pcap_hash != evidence["peer_pcap_sha256"]:
        raise ValueError("PCAP hash does not match the saved evidence")
    if CORE.stat().st_size != manifest["core_size_bytes"]:
        raise ValueError("Memory core size does not match the manifest")
    ranges = runpy.run_path(str(ROOT / "scripts/analyze-vbox-wg-memory.py"))["load_ranges"](CORE)
    reference = runpy.run_path(str(ROOT / "scripts/test_wg_core_decryption.py"))["decrypt"]
    with PCAP.open("rb") as stream:
        packets = list(_classic(stream))

    def decrypt(key: bytes, packet: bytes) -> bytes | None:
        cipher = ChaCha20_Poly1305.new(key=key, nonce=b"\0" * 4 + packet[8:16])
        try:
            return cipher.decrypt_and_verify(packet[16:-16], packet[-16:])
        except ValueError:
            return None

    sessions = []
    for episode in inventory["episodes"]:
        if not episode["transport_in_nominal_dump_window"]:
            continue
        initiator, responder = episode["initiator"], episode["responder"]
        ii = int(episode["initiator_index"], 0).to_bytes(4, "little")
        ri = int(episode["responder_index"], 0).to_bytes(4, "little")
        expected = {(initiator, responder): ri, (responder, initiator): ii}
        samples = {direction: [] for direction in expected}
        for packet in packets:
            direction = (packet.source, packet.destination)
            if (direction in expected and packet.number > episode["response_frame"]
                    and len(packet.udp) >= 32 and packet.udp[:4] == b"\x04\0\0\0"
                    and packet.udp[4:8] == expected[direction]):
                samples[direction].append(packet)
        sessions.append({"episode": episode, "indices": (ii, ri), "packets": samples,
                         "hits": {ii: 0, ri: 0}, "tested": set(), "keys": {}})

    # Include both indices because the driver keeps the local index in the
    # lookup entry and the remote index after the replay counter.
    digest = hashlib.sha256()
    with CORE.open("rb") as stream:
        for block in iter(lambda: stream.read(CHUNK), b""):
            digest.update(block)
        if digest.hexdigest() != manifest["core_sha256"] or digest.hexdigest() != evidence["core_sha256"]:
            raise ValueError("Memory core hash does not match the saved evidence")
        for extent in ranges:
            stream.seek(extent.file_start)
            offset = extent.file_start
            tail = b""
            while offset < extent.file_end:
                chunk = stream.read(min(CHUNK, extent.file_end - offset))
                if not chunk:
                    raise ValueError("Short guest-memory range")
                data = tail + chunk
                base = offset - len(tail)
                for session in sessions:
                    for index in session["indices"]:
                        hit = data.find(index, max(0, len(tail) - 3))
                        while hit != -1:
                            session["hits"][index] += 1
                            lower = max(extent.file_start, base + hit - WINDOW)
                            upper = min(extent.file_end, base + hit + WINDOW + 32)
                            cursor = stream.tell()
                            stream.seek(lower)
                            neighborhood = stream.read(upper - lower)
                            stream.seek(cursor)
                            for pos in range(len(neighborhood) - 31):
                                key = neighborhood[pos:pos + 32]
                                if key == bytes(32) or key in session["tested"]:
                                    continue
                                session["tested"].add(key)
                                for direction, samples in session["packets"].items():
                                    if not samples or direction in session["keys"]:
                                        continue
                                    plain = decrypt(key, samples[0].udp)
                                    if plain is not None:
                                        if reference(key, samples[0].udp) != plain:
                                            raise ValueError("Independent AEAD check disagreed")
                                        session["keys"][direction] = key
                            hit = data.find(index, hit + 1)
                offset += len(chunk)
                tail = data[-3:]

    findings = []
    for session in sessions:
        pings = {0: set(), 8: set()}
        directions = []
        for direction, samples in session["packets"].items():
            key = session["keys"].get(direction)
            authenticated = []
            keepalives = 0
            ping_frames = []
            if key is not None:
                for sample in samples:
                    plain = decrypt(key, sample.udp)
                    if plain is None:
                        continue
                    authenticated.append(sample.number)
                    if not plain:
                        keepalives += 1
                    ping = validate_ping(plain, direction)
                    if ping is not None:
                        pings[ping[1]].add(ping[0])
                        ping_frames.append(sample.number)
            directions.append({"source": direction[0], "destination": direction[1],
                               "captured_packets": len(samples), "authenticated_frames": authenticated,
                               "checksum_valid_lab_ping_frames": ping_frames, "keepalives": keepalives})
        findings.append({"initiation_frame": session["episode"]["initiation_frame"],
                         "response_frame": session["episode"]["response_frame"],
                         "index_occurrences": [session["hits"][index] for index in session["indices"]],
                         "unique_candidate_fields": len(session["tested"]),
                         "matched_echo_request_reply_pairs": len(pings[0] & pings[8]),
                         "directions": directions})
    report = {"created_utc": datetime.now(timezone.utc).isoformat(), "memory_sha256": digest.hexdigest(),
              "pcap_sha256": pcap_hash, "pt_load_segments": len(ranges),
              "candidate_radius_bytes": WINDOW, "candidate_step_bytes": 1, "results": findings,
              "scope": "Only the two saved lab sessions with nominal dump overlap. Negative results apply to the bounded search."}
    with output.open("x", encoding="utf-8") as out:
        json.dump(report, out, indent=2)
        out.write("\n")
    print(f"Wrote {output}")


if __name__ == "__main__":
    main()
