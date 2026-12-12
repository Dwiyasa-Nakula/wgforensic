"""Rescore saved formal PCAP findings by capture membership, without UTC anchoring.

This does not rerun or modify the frozen v1 analyzer outputs. See
docs/formal-linux-scoring-v2-timestamp-amendment.md.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V1 = ROOT / "results" / "formal-scoring-v1"
V2 = ROOT / "results" / "formal-scoring-v2"
SPEC = ROOT / "docs" / "formal-linux-scoring-v2-timestamp-amendment.md"
CLAIMS = ("handshake_initiation", "handshake_response", "tunnel_transport")
ACTIVE = {"S1", "S2", "S3", "S4a", "S4b", "S5a", "S5b"}
TRAFFIC = ACTIVE - {"S1"}
CLIENT, PEER = "192.168.56.10", "192.168.56.20"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def eligible(finding: dict, pcap: Path, expected_hash: str) -> bool:
    return (finding.get("category") == "network"
            and Path(finding.get("source", "")).resolve() == pcap.resolve()
            and finding.get("source_sha256") == expected_hash
            and re.fullmatch(r"packet [1-9][0-9]*", finding.get("locator") or "") is not None)


def matches(finding: dict, claim: str) -> bool:
    title, data = finding.get("title", ""), finding.get("data") or {}
    if claim == "handshake_initiation":
        return (title.startswith("WireGuard handshake initiation observed")
                and data.get("source_ip") == CLIENT and data.get("destination_ip") == PEER
                and data.get("destination_port") == 51820)
    if claim == "handshake_response":
        return (title.startswith("WireGuard handshake response observed")
                and data.get("source_ip") == PEER and data.get("destination_ip") == CLIENT
                and data.get("source_port") == 51820
                and "correlated_initiation_packet" in data)
    if claim == "tunnel_transport":
        return (title.startswith("WireGuard transport packets observed")
                and data.get("count", 0) > 0
                and ((data.get("source_ip") == CLIENT and data.get("destination_ip") == PEER
                      and data.get("destination_port") == 51820)
                     or (data.get("source_ip") == PEER and data.get("destination_ip") == CLIENT
                         and data.get("source_port") == 51820)))
    raise ValueError(claim)


def truth(entry: dict, claim: str) -> bool:
    if entry["view"] == "post":
        return False
    if claim == "tunnel_transport":
        return entry["scenario_id"] in TRAFFIC
    return entry["scenario_id"] in ACTIVE


def main() -> None:
    if V2.exists():
        raise ValueError(f"v2 score already exists; preserve it: {V2}")
    lock = read(V1 / "evaluator" / "lock.json")
    if sha256(ROOT / "scripts" / "evaluate_linux_formal.py") != lock["evaluation_script_sha256"]:
        raise ValueError("v1 evaluator changed")
    if sha256(ROOT / "docs" / "formal-linux-scoring-v1.md") != lock["spec_sha256"]:
        raise ValueError("v1 specification changed")
    completion = read(V1 / "analysis" / "completion.json")
    if completion.get("invocations") != 108 or not completion.get("all_succeeded"):
        raise ValueError("v1 analysis incomplete")
    mapping = read(V1 / "evaluator" / "mapping.json")
    units = []
    for entry in mapping:
        if not entry["capture"]:
            continue
        verification = read(ROOT / "results" / "lifecycle-study" / entry["run_id"] / "verification.json")
        if verification.get("run_id") != entry["run_id"] or not verification.get("all_checks_passed"):
            raise ValueError(f"ground-truth witness mismatch: {entry['run_id']}")
        pcap = V1 / "blind-inputs" / entry["case_id"] / "outer.pcap"
        if sha256(pcap) != entry["capture"]["sha256"]:
            raise ValueError(f"PCAP hash changed: {entry['case_id']}")
        modes = ("pcap", "combined") if entry["view"] == "main" else ("pcap",)
        for mode in modes:
            case = read(V1 / "analysis" / entry["case_id"] / mode / "case.json")
            if case.get("case_id") != entry["case_id"]:
                raise ValueError("analyzer case ID mismatch")
            if not any(e.get("kind") == "pcap" and e.get("sha256") == entry["capture"]["sha256"]
                       for e in case.get("evidence", [])):
                raise ValueError("analyzer PCAP provenance mismatch")
            findings = [f for f in case.get("findings", [])
                        if eligible(f, pcap, entry["capture"]["sha256"])]
            for claim in CLAIMS:
                expected = truth(entry, claim)
                observed = any(matches(f, claim) for f in findings)
                units.append({"run_id": entry["run_id"], "scenario_id": entry["scenario_id"],
                              "view": entry["view"], "case_id": entry["case_id"],
                              "mode": mode, "claim": claim, "truth": int(expected),
                              "predicted": int(observed),
                              "outcome": "TP" if expected and observed else "FN" if expected else
                              "FP" if observed else "TN"})
    if len(units) != 189:
        raise ValueError(f"expected 189 network units, got {len(units)}")
    V2.mkdir(parents=True)
    with (V2 / "network-claim-units.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(units[0]))
        writer.writeheader()
        writer.writerows(units)
    groups = defaultdict(list)
    for row in units:
        groups[row["view"], row["mode"], row["claim"]].append(row)
    metrics = []
    for (view, mode, claim), group in sorted(groups.items()):
        counts = {name: sum(row["outcome"] == name for row in group)
                  for name in ("TP", "FP", "FN", "TN")}
        tp, fp, fn, tn = (counts[name] for name in ("TP", "FP", "FN", "TN"))
        metrics.append({"view": view, "mode": mode, "claim": claim, "units": len(group),
                        **counts, "precision": tp / (tp + fp) if tp + fp else None,
                        "recall": tp / (tp + fn) if tp + fn else None,
                        "false_positive_rate": fp / (fp + tn) if fp + tn else None})
    write(V2 / "metrics.json", {"created_utc": datetime.now(timezone.utc).isoformat(),
                                "spec_sha256": sha256(SPEC),
                                "rescorer_sha256": sha256(Path(__file__)),
                                "v1_tool_source_sha256": lock["tool_source_sha256"],
                                "v1_analysis_invocations": 108,
                                "network_claim_units": len(units), "metrics": metrics,
                                "packet_utc_timeline_scored": False})
    print(f"Saved v2 network score: {len(units)} capture-bounded claim units.")


if __name__ == "__main__":
    main()
