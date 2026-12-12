"""Validate AES-GCM transport using a Windows lab core and paired U24 captures."""

from __future__ import annotations

import argparse
import ctypes as ffi
import hashlib
import ipaddress
import json
import runpy
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / ".analysis-tools/windows-offline"), str(ROOT / "wgforensic")]
from Crypto.Cipher import AES
from wgforensic.pcap import _classic

SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76 ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115 04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84 53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8 51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973 60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479 e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a 703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df 8ca1890dbfe6426841992d0fb054bb16"
)
PEER_OUTER = "192.168.56.105"
PEER_INNER = b"\x0a\xf0\x00\x01"
MAX_DELTA_SECONDS = 0.25
MAX_SEEDS_PER_DIRECTION = 6
KEEPALIVE = bytes.fromhex("2a187bf3641eb4cb07ed2d0a981fc748")


def schedule_key(schedule: bytes, endian: str) -> bytes | None:
    if len(schedule) != 240:
        return None
    words = struct.unpack(endian + "60I", schedule)
    rcon = 1
    for i in range(8, 60):
        previous = words[i - 1]
        if i % 8 == 0:
            rotated = ((previous << 8) & 0xFFFFFFFF) | (previous >> 24)
            previous = int.from_bytes(rotated.to_bytes(4, "big").translate(SBOX), "big") ^ (rcon << 24)
            rcon = (rcon << 1) ^ (0x11B if rcon & 0x80 else 0)
        elif i % 8 == 4:
            previous = int.from_bytes(previous.to_bytes(4, "big").translate(SBOX), "big")
        if words[i - 8] ^ previous != words[i]:
            return None
    return struct.pack(">8I", *words[:8])


def inner_packets(path: Path) -> list[tuple[int, float, str, bytes]]:
    with path.open("rb") as stream:
        header = stream.read(24)
        formats = {b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
                   b"\xa1\xb2\xc3\xd4": (">", 1_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000)}
        endian, rate = formats[header[:4]]
        if struct.unpack_from(endian + "I", header, 20)[0] != 101:
            raise ValueError("Expected a raw-IP inner capture from the Ubuntu TUN device")
        packets = []
        for number in range(1, 100_001):
            record = stream.read(16)
            if not record:
                return packets
            sec, fraction, included, _ = struct.unpack(endian + "IIII", record)
            if not 20 <= included <= 65535:
                raise ValueError(f"Unexpected inner capture record {number}")
            frame = stream.read(included)
            if len(frame) != included:
                raise ValueError(f"Truncated inner capture record {number}")
            total = int.from_bytes(frame[2:4], "big")
            if frame[0] >> 4 == 4 and frame[9] == 1 and frame[12:16] == PEER_INNER:
                packets.append((number, sec + fraction / rate, "peer_to_windows", frame[:total]))
            elif frame[0] >> 4 == 4 and frame[9] == 1 and frame[16:20] == PEER_INNER:
                packets.append((number, sec + fraction / rate, "windows_to_peer", frame[:total]))
        raise ValueError("Too many packets for the bounded lab probe")


def nonce_tail(ecb, packet: bytes, plaintext: bytes) -> bytes | None:
    keystream = bytes(left ^ right for left, right in zip(packet[24:40], plaintext[:16]))
    counter = ecb.decrypt(keystream)
    if counter[:4] == packet[4:8] and counter[-4:] == b"\0\0\0\x02":
        return counter[4:12]
    return None


def authenticated_plaintext(key: bytes, tail: bytes, packet: bytes) -> bytes | None:
    cipher = AES.new(key, AES.MODE_GCM, nonce=packet[4:8] + tail)
    cipher.update(packet[:8])
    try:
        return cipher.decrypt_and_verify(packet[24:], packet[8:24])
    except ValueError:
        return None


def load_openssl():
    lib = ffi.CDLL(str(Path(sys.base_prefix) / "DLLs/libcrypto-3.dll"))
    ptr = ffi.c_void_p
    length = ffi.POINTER(ffi.c_int)
    lib.EVP_CIPHER_CTX_new.argtypes = []
    lib.EVP_CIPHER_CTX_new.restype = ptr
    lib.EVP_CIPHER_CTX_free.argtypes = [ptr]
    lib.EVP_CIPHER_CTX_free.restype = None
    lib.EVP_aes_256_gcm.argtypes = []
    lib.EVP_aes_256_gcm.restype = ptr
    lib.EVP_DecryptInit_ex.argtypes = [ptr, ptr, ptr, ffi.c_char_p, ffi.c_char_p]
    lib.EVP_DecryptUpdate.argtypes = [ptr, ptr, length, ffi.c_char_p, ffi.c_int]
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [ptr, ffi.c_int, ffi.c_int, ptr]
    lib.EVP_DecryptFinal_ex.argtypes = [ptr, ptr, length]
    return lib


def openssl_plaintext(lib, key: bytes, tail: bytes, packet: bytes) -> bytes:
    context = lib.EVP_CIPHER_CTX_new()
    if not context:
        raise RuntimeError("OpenSSL could not allocate an EVP context")
    encrypted = packet[24:]
    output = ffi.create_string_buffer(len(encrypted) + 16)
    tag = ffi.create_string_buffer(packet[8:24])
    used = ffi.c_int()
    final = ffi.c_int()
    try:
        if (lib.EVP_DecryptInit_ex(context, lib.EVP_aes_256_gcm(), None, key, packet[4:8] + tail) != 1
                or lib.EVP_DecryptUpdate(context, None, ffi.byref(used), packet[:8], 8) != 1
                or lib.EVP_DecryptUpdate(context, output, ffi.byref(used), encrypted, len(encrypted)) != 1
                or lib.EVP_CIPHER_CTX_ctrl(context, 0x11, 16, tag) != 1
                or lib.EVP_DecryptFinal_ex(context, ffi.byref(output, used.value), ffi.byref(final)) != 1):
            raise ValueError("Independent OpenSSL AES-GCM verification failed")
        return output.raw[:used.value + final.value]
    finally:
        lib.EVP_CIPHER_CTX_free(context)


def checksum_valid(data: bytes) -> bool:
    if len(data) % 2:
        data += b"\0"
    total = sum(word for word, in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def packet_content(data: bytes, matches: list[int]) -> dict:
    record = {"plaintext_bytes": len(data), "matching_inner_frames": matches}
    if data == KEEPALIVE:
        record["kind"] = "openvpn_keepalive"
        return record
    ip_header = (data[0] & 15) * 4 if data else 0
    if (len(data) >= ip_header + 8 and ip_header >= 20 and data[0] >> 4 == 4
            and data[9] == 1 and data[ip_header + 1] == 0 and data[ip_header] in (0, 8)):
        icmp = data[ip_header:]
        record.update({
            "kind": "ipv4_icmp_echo_request" if icmp[0] == 8 else "ipv4_icmp_echo_reply",
            "source": str(ipaddress.IPv4Address(data[12:16])),
            "destination": str(ipaddress.IPv4Address(data[16:20])),
            "identifier": int.from_bytes(icmp[4:6], "big"),
            "sequence": int.from_bytes(icmp[6:8], "big"),
            "payload_bytes": len(icmp) - 8,
            "ipv4_checksum_valid": checksum_valid(data[:ip_header]),
            "icmp_checksum_valid": checksum_valid(icmp),
        })
    else:
        record["kind"] = "unclassified_authenticated_data"
    return record


def keys_in_core(core: Path, ranges) -> tuple[int, int, set[bytes]]:
    with tempfile.TemporaryDirectory(prefix="ovpn-ram-ranges-") as directory:
        locations = Path(directory) / "ranges.json"
        locations.write_text(json.dumps([{"start": r.file_start, "end": r.file_end} for r in ranges]))
        scan = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                               str(ROOT / "scripts/Find-OpenVpnAesScheduleOffsets.ps1"), str(core), str(locations)],
                              capture_output=True, text=True)
        if scan.returncode:
            raise RuntimeError(f"AES schedule scanner failed: {scan.stderr.strip()}")
    candidates = [int(line) for line in scan.stdout.splitlines() if line.strip()]
    keys = set()
    hits = 0
    with core.open("rb") as stream:
        for offset in candidates:
            stream.seek(offset)
            schedule = stream.read(240)
            key = schedule_key(schedule, ">") or schedule_key(schedule, "<")
            if key is not None:
                hits += 1
                keys.add(key)
    return len(candidates), hits, keys


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", type=Path)
    parser.add_argument("core", type=Path)
    parser.add_argument("--output", type=Path, help="Write the result to a new JSON file")
    args = parser.parse_args()
    core = args.core.resolve(strict=True)
    output = args.output or args.case / "transport-validation.json"
    if output.exists():
        parser.error(f"Output already exists: {output}")
    manifest = json.loads(core.with_name("manifest.json").read_text(encoding="utf-8-sig"))
    with core.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != manifest["core_sha256"].lower():
            raise ValueError("Core SHA-256 mismatch")
    if core.stat().st_size != manifest["core_size_bytes"]:
        raise ValueError("Core size mismatch")
    expected = dict(reversed(line.split()) for line in (args.case / "peer-capture.sha256").read_text().splitlines())
    for name in ("outer.pcap", "inner.pcap"):
        if hashlib.sha256((args.case / name).read_bytes()).hexdigest() != expected[name]:
            raise ValueError(f"Capture hash mismatch: {name}")
    ranges = runpy.run_path(str(ROOT / "scripts/analyze-vbox-wg-memory.py"))["load_ranges"](core)
    inner = inner_packets(args.case / "inner.pcap")
    data_groups = defaultdict(list)
    with (args.case / "outer.pcap").open("rb") as stream:
        for packet in _classic(stream):
            if not packet.timestamp or len(packet.udp) <= 24 or packet.udp[0] >> 3 != 9:
                continue
            if (packet.destination, packet.destination_port) == (PEER_OUTER, 1194):
                group = (packet.source_port, packet.udp[0] & 7, "windows_to_peer")
            elif (packet.source, packet.source_port) == (PEER_OUTER, 1194):
                group = (packet.destination_port, packet.udp[0] & 7, "peer_to_windows")
            else:
                continue
            data_groups[group].append(packet)
    seed_groups = {}
    for group, packets in data_groups.items():
        pairs = [(abs(packet.timestamp.timestamp() - stamp), packet, number, frame)
                 for packet in packets for number, stamp, direction, frame in inner
                 if direction == group[2] and len(frame) == len(packet.udp) - 24
                 and abs(packet.timestamp.timestamp() - stamp) <= MAX_DELTA_SECONDS]
        seed_groups[group] = sorted(pairs, key=lambda pair: pair[0])[:MAX_SEEDS_PER_DIRECTION]
    candidates, schedules, keys = keys_in_core(core, ranges)
    openssl = load_openssl()
    last_outer = None
    results = []
    for group, packets in data_groups.items():
        seeds = seed_groups[group]
        seed_match = None
        validated = {}
        for key in keys if seeds else ():
            ecb = AES.new(key, AES.MODE_ECB)
            for _, seed, number, plaintext in seeds:
                tail = nonce_tail(ecb, seed.udp, plaintext)
                if tail is not None and authenticated_plaintext(key, tail, seed.udp) == plaintext:
                    seed_match = {"outer_frame": seed.number, "inner_frame": number}
                    for packet in packets:
                        recovered = authenticated_plaintext(key, tail, packet.udp)
                        if recovered is not None:
                            if openssl_plaintext(openssl, key, tail, packet.udp) != recovered:
                                raise ValueError(f"The two AES-GCM implementations disagree on frame {packet.number}")
                            validated[packet.number] = recovered
                    break
            if seed_match:
                break
        refs = defaultdict(list)
        for number, _, direction, frame in inner:
            if direction == group[2]:
                refs[frame].append(number)
        matching_inner = {number for frame in validated.values() for number in refs[frame]}
        details = [{"outer_frame": packet.number, **packet_content(validated[packet.number], refs[validated[packet.number]])}
                   for packet in packets if packet.number in validated]
        group_last = max(packet.timestamp for packet in packets)
        last_outer = max(last_outer, group_last) if last_outer else group_last
        results.append({"client_port": group[0], "key_id": group[1], "direction": group[2],
                        "outer_data_packets": len(packets), "seed_pairs_tested_limit": len(seeds),
                        "authenticated_frames": sorted(validated), "seed_match": seed_match,
                        "byte_matching_inner_frames": sorted(matching_inner), "packet_contents": details})
    report = {"verified_utc": datetime.now(timezone.utc).isoformat(),
              "core_sha256": manifest["core_sha256"], "captures_sha256": expected,
              "memory_bytes_examined": sum(r.file_end - r.file_start for r in ranges),
              "candidate_word_offsets": candidates, "verified_aes256_schedules": schedules,
              "unique_schedule_keys": len(keys), "inner_probe_packets": len(inner), "results": results,
              "aead_verification_implementations": ["PyCryptodome AES-GCM", "OpenSSL EVP AES-GCM"],
              "last_outer_data_utc": last_outer.isoformat() if last_outer else None,
              "memory_started_utc": manifest["started_utc"], "memory_completed_utc": manifest["completed_utc"],
              "scope": "Four-byte-aligned intact forward AES-256 schedules. Seeds used same-direction, equal-length packets within 250 ms on U24. Reports contain frame locators and counts."}
    with output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(f"Checked {len(keys)} unique AES-256 schedule keys against {len(results)} captured directions.")


if __name__ == "__main__":
    main()
