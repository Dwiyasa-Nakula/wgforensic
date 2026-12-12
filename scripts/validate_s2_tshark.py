#!/usr/bin/env python3
"""Independently compare the S2 rehearsal's outer WireGuard packet counts."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path


PROJECT = Path(__file__).resolve().parent.parent
RUN = PROJECT / "results" / "lifecycle-rehearsal" / "rehearsal-S2-02"
PCAP = RUN / "outer.pcap"
VERIFICATION = RUN / "verification.json"
OUTPUT = RUN / "tshark-validation.json"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    tshark = shutil.which("tshark") or r"C:\Program Files\Wireshark\tshark.exe"
    if not Path(tshark).is_file():
        raise RuntimeError("TShark is not installed at the expected path")
    expected = json.loads(VERIFICATION.read_text(encoding="utf-8"))
    if expected["run_id"] != "rehearsal-S2-02" or not expected["all_checks_passed"]:
        raise RuntimeError("S2 rehearsal verification is absent or failed")
    before = sha256(PCAP)
    command = [
        tshark, "-n", "-2", "-r", str(PCAP),
        "-d", "udp.port==51820,wg", "-Y", "wg", "-T", "fields",
        "-e", "frame.number", "-e", "wg.type", "-e", "udp.length",
        "-e", "ip.src", "-e", "ip.dst",
    ]
    version = subprocess.run([tshark, "--version"], capture_output=True, text=True, check=True).stdout.splitlines()[0]
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    counts = {"initiation": 0, "response": 0, "keepalive": 0, "transport": 0}
    directions: dict[str, int] = {}
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) != 5:
            raise RuntimeError(f"Unexpected TShark row: {line!r}")
        frame, message_type, udp_length, source, destination = fields
        if not frame.isdigit() or not udp_length.isdigit():
            raise RuntimeError(f"Unexpected TShark packet fields: {line!r}")
        if message_type == "1":
            counts["initiation"] += 1
        elif message_type == "2":
            counts["response"] += 1
        elif message_type == "4" and int(udp_length) == 40:
            counts["keepalive"] += 1
        elif message_type == "4":
            counts["transport"] += 1
        else:
            raise RuntimeError(f"Unexpected WireGuard message type: {line!r}")
        direction = f"{source} -> {destination}"
        directions[direction] = directions.get(direction, 0) + 1
    after = sha256(PCAP)
    checks = {
        "same_packet_counts": counts == expected["pcap"]["wireguard_structures"],
        "capture_hash_matches_verification": before == expected["pcap"]["sha256"],
        "capture_hash_unchanged": before == after,
        "only_recorded_underlay_hosts": set(directions) == {
            "192.168.56.10 -> 192.168.56.20",
            "192.168.56.20 -> 192.168.56.10",
        },
    }
    record = {
        "source": "TShark native WireGuard dissector, independent of the project PCAP parser",
        "tshark_version": version,
        "pcap_sha256_before": before,
        "pcap_sha256_after": after,
        "counts": counts,
        "directions": directions,
        "checks": checks,
        "all_checks_passed": all(checks.values()),
        "command": command,
    }
    OUTPUT.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"TShark validation: {OUTPUT}")
    print(f"Checks: {sum(checks.values())}/{len(checks)} passed")
    return 0 if record["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
