#!/usr/bin/env python3
"""Cross-check the collected Linux matrix before blind scoring."""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
REGISTER = PROJECT / "results/run-register.csv"
STUDY = PROJECT / "results/lifecycle-study"
BASELINE = "d136ee20-41b8-4c48-98f7-f6700fb2500a"
EXPECTED = {name: 3 for name in ("N0", "N1", "S0", "S1", "S2", "S3", "S4a", "S4b", "S5a", "S5b")}


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    with REGISTER.open(newline="", encoding="utf-8-sig") as stream:
        rows = list(csv.DictReader(stream))
    failures: list[str] = []
    statuses = Counter(row["status"] for row in rows)
    collected = [row for row in rows if row["status"] == "collected"]
    scenarios = Counter(row["scenario_id"] for row in collected)
    if len(rows) != 34 or len({row["run_id"] for row in rows}) != 34:
        failures.append("register row count or run-ID uniqueness")
    if statuses != {"collected": 30, "invalid": 4}:
        failures.append(f"register statuses: {dict(statuses)}")
    if dict(scenarios) != EXPECTED:
        failures.append(f"collected scenario counts: {dict(scenarios)}")

    timing_by_scenario: dict[str, Counter] = defaultdict(Counter)
    timing_unqualified: list[str] = []
    case_summaries = []
    for row in collected:
        run_id = row["run_id"]
        run_dir = STUDY / run_id
        problems = []
        try:
            manifest_path = run_dir / "run-manifest.json"
            verify_path = run_dir / "verification.json"
            chain_path = run_dir / "disk-chain.json"
            manifest = read_json(manifest_path)
            verification = read_json(verify_path)
            chain = read_json(chain_path)
            if manifest["run_id"] != run_id or manifest["status"] != "collected":
                problems.append("run manifest identity/status")
            if verification["run_id"] != run_id or not verification["all_checks_passed"]:
                problems.append("verification identity/status")
            checks = verification["checks"]
            if not all(checks.values()):
                problems.append("one or more verification checks are false")
            if manifest["verification_sha256"] != sha256(verify_path):
                problems.append("verification file hash")
            if manifest["disk_chain_sha256"] != sha256(chain_path):
                problems.append("disk-chain file hash")
            if chain["snapshot_uuid"] != manifest["post_snapshot_uuid"] or chain["metadata_only"]:
                problems.append("snapshot chain identity/completeness")
            if len(chain["chain_root_to_snapshot"]) < 4 or any(
                not item.get("sha256") for item in chain["chain_root_to_snapshot"]
            ):
                problems.append("VDI chain hash inventory")
            if manifest["baseline_snapshot_uuid"] != BASELINE or row["baseline_snapshot_id"] != BASELINE:
                problems.append("baseline identity")
            if row["post_checkpoint_id"] != manifest["post_snapshot_uuid"]:
                problems.append("register post snapshot")
            if row["pcap_sha256"] != manifest["pcap_sha256"]:
                problems.append("register main PCAP hash")
            preflight = Path(manifest["preflight_path"])
            if not preflight.is_file() or sha256(preflight) != manifest["preflight_sha256"]:
                problems.append("preflight record hash")

            captures = [read_json(run_dir / "capture.json")]
            if row["scenario_id"] == "S4b":
                captures.append(read_json(run_dir / "capture-after-restart.json"))
            if captures[0]["pcap_sha256"] != manifest["pcap_sha256"]:
                problems.append("main capture/manifest hash")
            if row["scenario_id"] == "S4b" and captures[1]["pcap_sha256"] != manifest["after_restart_pcap_sha256"]:
                problems.append("restart capture/manifest hash")
            for capture in captures:
                name = capture["pcap_path"]
                path = run_dir / name
                if (not path.is_file() or path.stat().st_size != capture["pcap_bytes"]
                        or sha256(path) != capture["pcap_sha256"]):
                    problems.append(f"PCAP bytes/hash: {name}")

            ground_path = Path(manifest["ground_truth_manifest"])
            ground = read_json(ground_path)
            if ground["run_id"] != run_id or ground["scenario_id"] != row["scenario_id"]:
                problems.append("ground-truth manifest identity")
            for source in ground["sources"]:
                path = run_dir / source["path"]
                if (not path.is_file() or path.stat().st_size != source["bytes"]
                        or sha256(path) != source["sha256"]):
                    problems.append(f"ground-truth source: {source['path']}")
            for phase in ("pre", "post"):
                view = (manifest.get("paired_views") or {}).get(phase)
                if view is not None:
                    for path_key, hash_key in (
                        ("live_manifest", "live_manifest_sha256"),
                        ("sanitized_export_manifest", "sanitized_export_manifest_sha256"),
                    ):
                        path = Path(view[path_key])
                        if not path.is_file() or sha256(path) != view[hash_key]:
                            problems.append(f"{phase} {path_key}")
            timing = bool(manifest["subsecond_timing_qualified"])
            timing_by_scenario[row["scenario_id"]]["qualified" if timing else "unqualified"] += 1
            if not timing:
                timing_unqualified.append(run_id)
            case_summaries.append({"run_id": run_id, "scenario_id": row["scenario_id"],
                                   "checks_passed": sum(checks.values()), "checks_total": len(checks),
                                   "pcap_segments": len(captures), "subsecond_timing_qualified": timing,
                                   "post_snapshot_uuid": manifest["post_snapshot_uuid"],
                                   "problems": problems})
        except (OSError, KeyError, ValueError, TypeError) as exc:
            problems.append(str(exc))
            case_summaries.append({"run_id": run_id, "scenario_id": row["scenario_id"],
                                   "problems": problems})
        failures.extend(f"{run_id}: {item}" for item in problems)

    for row in rows:
        if row["status"] == "invalid" and not (STUDY / row["run_id"] / "invalid-preservation.json").is_file():
            failures.append(f"{row['run_id']}: invalid preservation missing")
    output = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "record and referenced-file integrity before blind scoring",
        "audit_script_sha256": sha256(Path(__file__)),
        "register_sha256": sha256(REGISTER),
        "register_rows": len(rows),
        "status_counts": dict(statuses),
        "collected_by_scenario": dict(scenarios),
        "timing_by_scenario": {key: dict(value) for key, value in sorted(timing_by_scenario.items())},
        "timing_unqualified_run_ids": timing_unqualified,
        "case_summaries": case_summaries,
        "failures": failures,
        "ready_for_blind_scoring": not failures,
        "limitation": "This audit checks stored VDI-chain records and their hashes; it does not rehash the underlying VDI bytes or score forensic claims.",
    }
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = STUDY / f"formal-matrix-audit-{stamp}.json"
    path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"Matrix audit: {path}")
    print(f"Collected: {len(collected)}/30; invalid: {statuses['invalid']}; failures: {len(failures)}")
    print(f"Subsecond timing qualified: {len(collected) - len(timing_unqualified)}/{len(collected)}")
    if failures:
        for item in failures:
            print(f"Failed: {item}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
