#!/usr/bin/env python3
"""Record the S4b-01 capture loss and retain its invalid post snapshot."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
RUN = PROJECT / "results/lifecycle-study/linux-S4b-01"
REGISTER = PROJECT / "results/run-register.csv"
SNAPSHOT = "18f57614-8159-4508-90d5-a7f133ae3b6a"


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> None:
    output = RUN / "invalid-preservation.json"
    if output.exists():
        raise ValueError("S4b-01 invalid preservation already exists")
    verification = read_json(RUN / "verification.json")
    main = read_json(RUN / "capture.json")
    after = read_json(RUN / "capture-after-restart.json")
    chain = read_json(RUN / "invalid-disk-chain.json")
    first = RUN / "outer.pcap"
    second = RUN / "outer-after-restart.pcap"
    expected_failures = {"main_capture_hash_and_size", "main_capture_handshake_and_transport"}
    failed = {name for name, passed in verification["checks"].items() if not passed}
    if (verification["run_id"] != "linux-S4b-01" or failed != expected_failures):
        raise ValueError(f"unexpected verifier failures: {sorted(failed)}")
    if chain["snapshot_uuid"] != SNAPSHOT or chain["metadata_only"] or len(chain["chain_root_to_snapshot"]) != 4:
        raise ValueError("post snapshot chain is incomplete or different")
    if main["pcap_sha256"] == sha256(first) or first.stat().st_size != 44:
        raise ValueError("main PCAP no longer matches the documented overwrite")
    if sha256(second) != after["pcap_sha256"] or second.stat().st_size != after["pcap_bytes"]:
        raise ValueError("post-restart capture changed")
    post_text = (RUN / "post-snapshot.txt").read_text(encoding="utf-8-sig")
    if SNAPSHOT not in post_text:
        raise ValueError("post snapshot command record does not match")

    evidence = []
    for relative in (
        "verification.json", "capture.json", "capture-after-restart.json",
        "outer.pcap", "outer-after-restart.pcap", "lifecycle-action.json",
        "clock-before.json", "clock-after.json", "peer-clock-before.json",
        "peer-clock-after.json", "post-snapshot.txt", "invalid-disk-chain.json",
    ):
        path = RUN / relative
        evidence.append({"path": relative, "bytes": path.stat().st_size, "sha256": sha256(path)})
    for phase in ("pre", "post"):
        for folder, manifest_name in (
            (f"wg-live-linux-S4b-01-{phase}", "manifest.json"),
            (f"wg-pilot-linux-S4b-01-{phase}", "export-manifest.json"),
        ):
            path = PROJECT / "vm-data" / folder / manifest_name
            evidence.append({"path": str(path.relative_to(PROJECT)).replace("\\", "/"),
                             "bytes": path.stat().st_size, "sha256": sha256(path)})
    record = {
        "run_id": "linux-S4b-01",
        "status": "invalid",
        "reason": "VirtualBox reopened and truncated the main NIC trace on restart before the second trace path was assigned.",
        "preserved_utc": datetime.now(timezone.utc).isoformat(),
        "post_snapshot_name": "linux-S4b-01-post",
        "post_snapshot_uuid": SNAPSHOT,
        "main_capture_recorded_sha256": main["pcap_sha256"],
        "main_capture_recorded_bytes": main["pcap_bytes"],
        "main_capture_observed_sha256": sha256(first),
        "main_capture_observed_bytes": first.stat().st_size,
        "after_restart_capture_valid": True,
        "verification_checks_passed": sum(verification["checks"].values()),
        "verification_checks_total": len(verification["checks"]),
        "snapshot_vdi_count": len(chain["chain_root_to_snapshot"]),
        "evidence": evidence,
        "note": "S4b-01 is excluded from scoring. The missing main PCAP cannot be reconstructed from the surviving trace header.",
    }
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")

    with REGISTER.open(newline="", encoding="utf-8-sig") as stream:
        rows = list(csv.DictReader(stream))
    selected = [row for row in rows if row["run_id"] == "linux-S4b-01"]
    if len(selected) != 1 or selected[0]["status"] != "invalid":
        raise ValueError("S4b-01 is not the one invalid register row")
    row = selected[0]
    row["baseline_snapshot_id"] = "d136ee20-41b8-4c48-98f7-f6700fb2500a"
    row["post_checkpoint_id"] = SNAPSHOT
    row["pcap_sha256"] = ""
    row["notes"] = ("Invalid S4b capture overwrite; invalid-preservation.json and invalid-disk-chain.json; "
                    "main PCAP lost, after-restart PCAP retained; not a scored replicate.")
    replacement = "linux-S4b-04"
    if any(item["run_id"] == replacement for item in rows):
        raise ValueError("S4b-04 already exists")
    new_row = {key: "" for key in rows[0]}
    new_row.update({"run_id": replacement, "scenario_id": "S4b", "replicate": "4",
                    "status": "planned", "notes": "Replacement for invalid S4b-01 per docs/formal-linux-amendment-20261110-s4b-capture.md"})
    position = next(index for index, item in enumerate(rows) if item["run_id"] == "linux-S4b-03")
    rows.insert(position + 1, new_row)
    with tempfile.NamedTemporaryFile("w", newline="", encoding="utf-8", dir=REGISTER.parent,
                                     prefix="run-register-", suffix=".tmp", delete=False) as stream:
        temporary = Path(stream.name)
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    os.replace(temporary, REGISTER)
    print(f"Invalid attempt preserved: {output}")
    print(f"Invalid post snapshot: linux-S4b-01-post {SNAPSHOT}")
    print(f"Replacement queued: {replacement}")


if __name__ == "__main__":
    main()
