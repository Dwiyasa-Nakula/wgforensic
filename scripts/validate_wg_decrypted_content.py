"""Validate inner packet structure after the redacted VM-core AEAD test.

Session-key bytes and plaintext are read only in process memory. The output
contains protocol metadata and exact lab-workload match flags, never payloads.
"""

from __future__ import annotations

import collections
import hashlib
import json
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from test_wg_core_decryption import CORE, OUTPUT, PCAP, decrypt  # noqa: E402
sys.path.insert(0, str(ROOT / "wgforensic"))
from wgforensic.pcap import _classic  # noqa: E402

TARGET = OUTPUT.parent / "decrypted-validation.json"


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def physical_address(core: Path, file_offset: int) -> int | None:
    with core.open("rb") as source:
        header = source.read(64)
        if header[:6] != b"\x7fELF\x02\x01":
            raise ValueError("expected ELF64 little-endian core")
        phoff = struct.unpack_from("<Q", header, 32)[0]
        entry_size, count = struct.unpack_from("<HH", header, 54)
        for index in range(count):
            source.seek(phoff + index * entry_size)
            record = source.read(entry_size)
            kind, _, offset, _, paddr, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", record)
            if kind == 1 and offset <= file_offset and file_offset + 32 <= offset + filesz:
                return paddr + file_offset - offset
    return None


def main() -> None:
    attempt = json.loads(OUTPUT.read_text(encoding="utf-8"))
    if not attempt["core_sha256_verified"]:
        raise ValueError("core was not verified")
    payload = (ROOT / "vm-data/wg-netlab-20261030-223825/workload.bin").read_bytes()
    with PCAP.open("rb") as source:
        packets = {p.number: p for p in _classic(source)}
    observed = []
    key_locations = []
    with CORE.open("rb") as source:
        for match in attempt["validated_key_locations"]:
            paddr = physical_address(CORE, match["key_file_offset"])
            if paddr is None:
                raise ValueError("candidate key is outside guest physical RAM")
            key_locations.append({"receiver_role": match["receiver_role"],
                                  "file_offset": match["key_file_offset"],
                                  "guest_physical_address": hex(paddr),
                                  "index_entry_type": 2,
                                  "key_offset_from_entry_index": 60})
            source.seek(match["key_file_offset"])
            key = source.read(32)
            source.seek(match["index_file_offset"] - 4)
            entry_type = struct.unpack("<I", source.read(4))[0]
            if entry_type != 2 or match["key_file_offset"] - match["index_file_offset"] != 60:
                raise ValueError("candidate key does not match expected keypair layout")
            for item in match["authenticated_packets"]:
                packet = packets[item["packet"]]
                plain = decrypt(key, packet.udp)
                if plain is None or hashlib.sha256(plain).hexdigest() != item["plaintext_sha256"]:
                    raise ValueError("packet AEAD revalidation failed")
                record = {"packet": packet.number, "receiver_role": match["receiver_role"],
                          "plaintext_bytes_including_padding": len(plain),
                          "plaintext_sha256": item["plaintext_sha256"],
                          "lab_workload_exact_bytes_contained": payload in plain,
                          "dns_name_wire_bytes_contained": b"\x05pilot\x04test\x00" in plain}
                if not plain:
                    record["kind"] = "authenticated empty keepalive"
                else:
                    if plain[0] >> 4 != 4 or len(plain) < 20:
                        raise ValueError("inner packet is not IPv4")
                    ihl = (plain[0] & 15) * 4
                    total = int.from_bytes(plain[2:4], "big")
                    if ihl < 20 or total > len(plain) or total < ihl:
                        raise ValueError("invalid IPv4 size")
                    if checksum(plain[:ihl]) != 0:
                        raise ValueError("inner IPv4 checksum failure")
                    proto = plain[9]
                    record.update({"kind": "IPv4", "ipv4_header_checksum_valid": True,
                                   "inner_ip_total_bytes": total, "padding_bytes": len(plain) - total,
                                   "src": ".".join(map(str, plain[12:16])),
                                   "dst": ".".join(map(str, plain[16:20])),
                                   "protocol": {6: "TCP", 17: "UDP"}.get(proto, str(proto))})
                    if proto in (6, 17) and total >= ihl + 4:
                        record["source_port"] = int.from_bytes(plain[ihl:ihl + 2], "big")
                        record["destination_port"] = int.from_bytes(plain[ihl + 2:ihl + 4], "big")
                    if proto == 17 and total >= ihl + 8 + 12:
                        dns = plain[ihl + 8:total]
                        if (record["source_port"] == 15353 or
                                record["destination_port"] == 15353):
                            record["dns_response_flag"] = bool(dns[2] & 0x80)
                            record["dns_questions"] = int.from_bytes(dns[4:6], "big")
                            record["dns_answers"] = int.from_bytes(dns[6:8], "big")
                            question = b"\x05pilot\x04test\x00\x00\x01\x00\x01"
                            record["expected_dns_question_present"] = question in dns
                            if record["dns_response_flag"] and question in dns:
                                answer = dns[dns.index(question) + len(question):]
                                if (len(answer) >= 16 and answer[:2] == b"\xc0\x0c"
                                        and answer[2:6] == b"\x00\x01\x00\x01"
                                        and answer[10:12] == b"\x00\x04"):
                                    record["dns_a_answer"] = ".".join(map(str, answer[12:16]))
                observed.append(record)
    observed.sort(key=lambda x: x["packet"])
    result = {"analysis_type": "wireguard_decrypted_inner_packet_metadata",
              "created_utc": datetime.now(timezone.utc).isoformat(),
              "source_aead_test": str(OUTPUT),
              "validated_session_key_locations": key_locations,
              "authenticated_packets": len(observed),
              "ipv4_packets_with_valid_header_checksum": sum(x.get("ipv4_header_checksum_valid", False)
                                                       for x in observed),
              "empty_keepalives": sum(x["kind"] == "authenticated empty keepalive" for x in observed),
              "protocol_counts": dict(collections.Counter(x.get("protocol", "keepalive") for x in observed)),
              "packets_containing_exact_1024_byte_lab_workload": [x["packet"] for x in observed
                                                                 if x["lab_workload_exact_bytes_contained"]],
              "packets_containing_pilot_test_dns_name": [x["packet"] for x in observed
                                                        if x["dns_name_wire_bytes_contained"]],
              "dns_a_answers": [{"packet": x["packet"], "address": x["dns_a_answer"]}
                                for x in observed if "dns_a_answer" in x],
              "packet_metadata": observed,
              "secret_bytes_exported": False, "plaintext_exported": False,
              "limits": ["Transport authentication validates the tested key for these packets only.",
                         "The source VM core and PCAP are one development pilot, outside the formal 30-run matrix.",
                         "This does not decrypt the later second-handshake session or Rosenpass run."]}
    TARGET.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Authenticated: {len(observed)}; IPv4: {result['ipv4_packets_with_valid_header_checksum']}; "
          f"keepalives: {result['empty_keepalives']}")
    print(f"Exact lab workload packets: {result['packets_containing_exact_1024_byte_lab_workload']}")
    print(TARGET)


if __name__ == "__main__":
    main()
