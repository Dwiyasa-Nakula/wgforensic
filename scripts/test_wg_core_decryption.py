"""Read-only, redacted WireGuard session-key test for the October lab core.

Search the verified VM core for the two first-handshake sender indices, inspect
nearby 32-byte fields, and accept a key only if it authenticates a captured
WireGuard transport packet. No key bytes or plaintext are written to disk.
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "wgforensic"))
from wgforensic.pcap import _classic  # noqa: E402

CORE = ROOT / "vm-data/vmcore-20261030-223841/ubuntu-vmcore.elf"
MANIFEST = CORE.parent / "manifest.json"
PCAP = ROOT / "vm-data/wg-netlab-20261030-223825/traffic.pcap"
OUTPUT = ROOT / "results/memory-analysis-20261030-223841/decryption-attempt.json"


def rot(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def quarter(x: list[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = rot(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = rot(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = rot(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = rot(x[b] ^ x[c], 7)


def chacha_block(key: bytes, nonce: bytes, counter: int) -> bytes:
    state = list(struct.unpack("<4I", b"expand 32-byte k"))
    state += list(struct.unpack("<8I", key))
    state += [counter] + list(struct.unpack("<3I", nonce))
    work = state.copy()
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13),
                           (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12),
                           (2, 7, 8, 13), (3, 4, 9, 14)):
            quarter(work, a, b, c, d)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(work, state)))


def poly1305(message: bytes, one_time_key: bytes) -> bytes:
    r = int.from_bytes(one_time_key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(one_time_key[16:], "little")
    acc = 0
    for start in range(0, len(message), 16):
        block = message[start:start + 16]
        acc = ((acc + int.from_bytes(block + b"\x01", "little")) * r) % (2**130 - 5)
    return ((acc + s) % 2**128).to_bytes(16, "little")


def decrypt(key: bytes, wg_payload: bytes) -> bytes | None:
    if len(key) != 32 or len(wg_payload) < 32 or wg_payload[:4] != b"\x04\0\0\0":
        return None
    nonce = b"\0" * 4 + wg_payload[8:16]
    ciphertext, tag = wg_payload[16:-16], wg_payload[-16:]
    mac_data = ciphertext + b"\0" * ((-len(ciphertext)) % 16)
    mac_data += struct.pack("<QQ", 0, len(ciphertext))
    expected = poly1305(mac_data, chacha_block(key, nonce, 0)[:32])
    if not __import__("hmac").compare_digest(expected, tag):
        return None
    plaintext = bytearray()
    for block_no in range((len(ciphertext) + 63) // 64):
        stream = chacha_block(key, nonce, block_no + 1)
        chunk = ciphertext[block_no * 64:(block_no + 1) * 64]
        plaintext.extend(a ^ b for a, b in zip(chunk, stream))
    return bytes(plaintext)


def self_test() -> None:
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    assert chacha_block(key, nonce, 1)[:16].hex() == "10f1e7e4d13b5915500fdd1fa32071c4"
    assert poly1305(b"Cryptographic Forum Research Group",
                    bytes.fromhex("85d6be7857556d337f4452fe42d506a8"
                                  "0103808afb0db2fd4abff6af4149f51b")).hex() == (
                                      "a8061dc1305136c6c22b8baf0c0127a9")


def scan() -> dict:
    self_test()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8-sig"))
    if CORE.stat().st_size != manifest["core_size_bytes"]:
        raise ValueError("core size mismatch")
    with PCAP.open("rb") as source:
        packets = list(_classic(source))
    first_init = next(p for p in packets if p.udp[:4] == b"\x01\0\0\0")
    first_response = next(p for p in packets if p.udp[:4] == b"\x02\0\0\0")
    cut = next(p.number for p in packets if p.number > first_response.number
               and p.udp[:4] == b"\x01\0\0\0")
    indices = {
        first_init.udp[4:8]: "initiator",
        first_response.udp[4:8]: "responder",
    }
    samples = {idx: [p for p in packets if first_response.number < p.number < cut
                     and p.udp[:4] == b"\x04\0\0\0" and p.udp[4:8] == idx]
               for idx in indices}
    # The entry.index field follows peer pointer, hlist node and type in the
    # upstream 64-bit index_hashtable_entry. Also allow nearby aligned fields
    # in case the guest's compiler layout differs from this source version.
    offsets: dict[bytes, set[int]] = {idx: set() for idx in indices}
    digest = hashlib.sha256()
    tail = b""
    processed = 0
    with CORE.open("rb") as source:
        while block := source.read(16 * 1024 * 1024):
            digest.update(block)
            window = tail + block
            base = processed - len(tail)
            for idx in indices:
                at = window.find(idx)
                while at >= 0:
                    offsets[idx].add(base + at)
                    at = window.find(idx, at + 1)
            processed += len(block)
            tail = window[-3:]
    if digest.hexdigest().lower() != manifest["core_sha256"].lower():
        raise ValueError("core SHA-256 mismatch")
    validated = []
    tests = 0
    with CORE.open("rb") as source:
        for idx, hits in offsets.items():
            for index_offset in sorted(hits):
                start = max(0, index_offset - 256)
                source.seek(start)
                data = source.read(512)
                # Byte-aligned sweep is bounded to the index's local structure;
                # authentication of a matching transport packet is the gate.
                for key_offset in range(0, len(data) - 31):
                    key = data[key_offset:key_offset + 32]
                    if key == b"\0" * 32:
                        continue
                    tests += 1
                    matches = []
                    for packet in samples[idx]:
                        plain = decrypt(key, packet.udp)
                        if plain is not None:
                            matches.append({"packet": packet.number,
                                            "plaintext_bytes": len(plain),
                                            "plaintext_sha256": hashlib.sha256(plain).hexdigest(),
                                            "inner_ip_version": plain[0] >> 4 if plain else None})
                    if matches:
                        validated.append({"receiver_role": indices[idx],
                                          "index_hex": idx.hex(),
                                          "index_file_offset": index_offset,
                                          "key_file_offset": start + key_offset,
                                          "authenticated_packets": matches})
    result = {
        "analysis_type": "wireguard_transport_aead_test_from_vm_core",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "core_path": str(CORE),
        "core_sha256_verified": True,
        "pcap_path": str(PCAP),
        "pcap_sha256": hashlib.sha256(PCAP.read_bytes()).hexdigest(),
        "target": "first-handshake transport packets captured before the second handshake",
        "index_hits": {indices[idx]: len(hits) for idx, hits in offsets.items()},
        "candidate_keys_tested": tests,
        "validated_key_locations": validated,
        "authenticated_packet_count": len({p["packet"] for match in validated
                                           for p in match["authenticated_packets"]}),
        "secret_bytes_exported": False,
        "plaintext_exported": False,
        "limits": ["No Rosenpass RAM exists in this source core.",
                   "Only the first WireGuard session overlaps the VM core.",
                   "A negative result with this bounded index-nearby scan does not prove session keys absent."],
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Authenticated packets: {result['authenticated_packet_count']}; "
          f"validated key locations: {len(validated)}")
    print(OUTPUT)
    return result


if __name__ == "__main__":
    scan()
