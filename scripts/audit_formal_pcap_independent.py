"""Audit formal captures with TShark and record their raw clock domain.

TShark is independent of the wgforensic packet decoder. This script reads
only blinded PCAPs and saved case output, never ground-truth or peer records.
It does not convert VirtualBox packet ticks to UTC.
"""

from __future__ import annotations

import collections
import hashlib
import json
import struct
import subprocess
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
V1 = ROOT / "results/formal-scoring-v1"
DEST = ROOT / "results/formal-independent-pcap-audit"
TSHARK = Path(r"C:\Program Files\Wireshark\tshark.exe")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for part in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(part)
    return digest.hexdigest()


def capture_ticks(path: Path) -> dict:
    """Read classic PCAP record headers without using the study decoder."""
    with path.open("rb") as stream:
        head = stream.read(24)
        formats = {
            b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
            b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
            b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
            b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
        }
        if head[:4] not in formats:
            raise ValueError(f"not a supported classic PCAP: {path}")
        byte_order, scale = formats[head[:4]]
        first = last = None
        count = 0
        while record := stream.read(16):
            if len(record) != 16:
                raise ValueError("short packet header")
            sec, fraction, included, original = struct.unpack(
                byte_order + "IIII", record)
            if included > 4 * 1024 * 1024 or included > original:
                raise ValueError("invalid packet length")
            if len(stream.read(included)) != included:
                raise ValueError("short packet")
            tick = sec + fraction / scale
            first = tick if first is None else first
            last = tick
            count += 1
    return {"packet_records": count, "first_raw_seconds": first,
            "last_raw_seconds": last, "fraction_scale": scale}


def tshark_packets(path: Path) -> list[dict]:
    fields = ("frame.number", "frame.time_epoch", "ip.src", "ip.dst",
              "udp.srcport", "udp.dstport", "udp.length", "wg.type",
              "wg.sender", "wg.receiver")
    command = [str(TSHARK), "-n", "-r", str(path),
               "-d", "udp.port==51820,wg", "-d", "udp.port==51821,wg",
               "-Y", "wg", "-T", "fields"]
    for field in fields:
        command += ["-e", field]
    result = subprocess.run(command, capture_output=True, text=True,
                            check=True, timeout=120)
    rows = []
    for line in result.stdout.splitlines():
        values = line.split("\t")
        if len(values) != len(fields):
            raise ValueError(f"unexpected TShark row: {line[:100]}")
        row = dict(zip(fields, values))
        if not row["wg.type"]:
            continue
        rows.append(row)
    return rows


def direction(row: dict) -> tuple:
    return (row["ip.src"], int(row["udp.srcport"]),
            row["ip.dst"], int(row["udp.dstport"]))


def compare(case: dict, rows: list[dict]) -> dict:
    by_frame = {int(row["frame.number"]): row for row in rows}
    observed = collections.Counter()
    expected = collections.Counter()
    observed_bytes = collections.Counter()
    expected_bytes = collections.Counter()
    errors = []
    for row in rows:
        kind = int(row["wg.type"], 0)
        if kind == 4:
            label = "keepalive" if int(row["udp.length"]) == 40 else "transport"
            key = (label, *direction(row), int(row["wg.receiver"], 0))
            observed[key] += 1
            observed_bytes[key] += int(row["udp.length"]) - 8
    findings = [f for f in case["findings"] if f["category"] == "network"]
    handshake_findings = [f for f in findings if f["level"] == "handshake"]
    for finding in handshake_findings:
        data = finding["data"]
        number = int(finding["locator"].split()[-1])
        row = by_frame.get(number)
        if row is None:
            errors.append(f"{finding['id']}: frame {number} missing in TShark")
            continue
        wanted_type = 2 if "receiver_index" in data else 1
        checks = {
            "type": int(row["wg.type"], 0) == wanted_type,
            "direction": direction(row) == (
                data["source_ip"], data["source_port"],
                data["destination_ip"], data["destination_port"]),
            "payload_bytes": int(row["udp.length"]) - 8 == data["packet_bytes"],
            "sender_index": int(row["wg.sender"], 0) == data["sender_index"],
        }
        if "receiver_index" in data:
            checks["receiver_index"] = (
                int(row["wg.receiver"], 0) == data["receiver_index"])
            checks["initiation_link"] = any(
                int(other["frame.number"]) == data["correlated_initiation_packet"]
                and int(other["wg.type"], 0) == 1
                and int(other["wg.sender"], 0) == data["receiver_index"]
                for other in rows)
        for key, passed in checks.items():
            if not passed:
                errors.append(f"{finding['id']}: {key} mismatch")
    for finding in findings:
        data = finding["data"]
        if "count" not in data:
            continue
        label = "transport" if finding["level"] == "activity" else "keepalive"
        key = (label, data["source_ip"], data["source_port"],
               data["destination_ip"], data["destination_port"],
               data["receiver_index"])
        expected[key] += data["count"]
        expected_bytes[key] += data["udp_payload_bytes"]
    if expected != observed:
        errors.append("transport/keepalive flow counts differ")
    if expected_bytes != observed_bytes:
        errors.append("transport/keepalive flow payload-byte totals differ")
    tshark_handshakes = sum(int(r["wg.type"], 0) in (1, 2) for r in rows)
    if tshark_handshakes != len(handshake_findings):
        errors.append("handshake count differs")
    counts = collections.Counter()
    for row in rows:
        kind = int(row["wg.type"], 0)
        label = {1: "initiation", 2: "response", 3: "cookie",
                 4: "keepalive" if int(row["udp.length"]) == 40
                 else "transport"}.get(kind, "other")
        counts[label] += 1
    if counts["cookie"] or counts["other"]:
        errors.append("unscored WireGuard message type observed")
    return {"tshark_counts": dict(counts),
            "saved_network_findings": len(findings),
            "saved_handshake_findings": len(handshake_findings),
            "saved_flow_packets": sum(expected.values()),
            "tshark_flow_packets": sum(observed.values()),
            "saved_flow_payload_bytes": sum(expected_bytes.values()),
            "tshark_flow_payload_bytes": sum(observed_bytes.values()),
            "errors": errors, "matches_saved_case": not errors}


def main() -> None:
    if not TSHARK.is_file():
        raise FileNotFoundError(TSHARK)
    mapping = json.loads((V1 / "evaluator/mapping.json").read_text())
    rows = []
    for entry in mapping:
        capture = entry.get("capture")
        if not capture:
            continue
        path = V1 / "blind-inputs" / entry["case_id"] / "outer.pcap"
        digest = sha256(path)
        if digest != capture["sha256"]:
            raise ValueError(f"capture hash mismatch: {entry['case_id']}")
        case_path = V1 / "analysis" / entry["case_id"] / "pcap/case.json"
        case = json.loads(case_path.read_text(encoding="utf-8"))
        ticks = capture_ticks(path)
        packets = tshark_packets(path)
        comparison = compare(case, packets)
        start = datetime.fromisoformat(capture["start_utc"].replace("Z", "+00:00"))
        first = ticks["first_raw_seconds"]
        rows.append({
            "run_id": entry["run_id"], "view": entry["view"],
            "case_id": entry["case_id"], "pcap_sha256": digest,
            "collector_start_utc": capture["start_utc"],
            "collector_stop_utc": capture["stop_utc"],
            "raw_clock": ticks,
            "first_raw_vs_collector_start_seconds":
                None if first is None else first - start.timestamp(),
            "absolute_utc_anchored": False,
            "clock_interpretation": "raw PCAP seconds; origin unverified",
            "independent_tshark": comparison,
        })
        print(f"{entry['run_id']} {entry['view']}: "
              f"{len(packets)} WG packets; match={comparison['matches_saved_case']}")
    summary = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "method": "independent TShark 4.x WireGuard dissector plus direct classic-PCAP header read",
        "tshark_version": subprocess.run([str(TSHARK), "--version"],
            capture_output=True, text=True, check=True).stdout.splitlines()[0],
        "captures": len(rows),
        "matches": sum(r["independent_tshark"]["matches_saved_case"] for r in rows),
        "unanchored": sum(not r["absolute_utc_anchored"] for r in rows),
        "limitations": [
            "TShark agreement validates structural dissection against a separate implementation, not peer authentication.",
            "Neither raw PCAP seconds nor TShark's epoch rendering establish an absolute UTC anchor for these VirtualBox captures.",
            "This audit compares saved analyzer observations, not ground-truth accuracy.",
        ],
        "rows": rows,
    }
    DEST.mkdir(exist_ok=True)
    output = DEST / "audit.json"
    output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Independent audit: {output} ({summary['matches']}/{len(rows)} match)")
    if summary["matches"] != len(rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
