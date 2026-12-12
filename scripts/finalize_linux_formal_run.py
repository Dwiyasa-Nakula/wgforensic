#!/usr/bin/env python3
"""Verify and register one formal Linux collection after its VM has shut down."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
VBOX = Path.home() / "VirtualBox VMs" / "WGCleanENV" / "WGCleanENV.vbox"
BASELINE = PROJECT / "results" / "formal-preflight" / "baseline-v3.json"
BASELINE_CHAIN = PROJECT / "results" / "formal-preflight" / "v3-disk-chain.json"
REGISTER = PROJECT / "results" / "run-register.csv"


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def clock_status(record: dict) -> bool:
    status = record.get("host_w32tm_status", "")
    leap = re.search(r"(?m)^Leap Indicator:\s*(\d+)", status)
    stratum = re.search(r"(?m)^Stratum:\s*(\d+)", status)
    return bool(
        record.get("host_w32tm_exit_code") == 0
        and leap and int(leap.group(1)) == 0
        and stratum and 1 <= int(stratum.group(1)) <= 15
    )


def best_sample(record: dict) -> dict:
    return record["samples"][int(record["shortest_round_trip_sample"]) - 1]


def clock_pair(run_dir: Path, prefix: str) -> dict:
    before = read_json(run_dir / f"{prefix}clock-before.json")
    after = read_json(run_dir / f"{prefix}clock-after.json")
    first = best_sample(before)
    last = best_sample(after)
    shift = abs(last["guest_minus_host_ms"] - first["guest_minus_host_ms"])
    qualified = (
        clock_status(before) and clock_status(after)
        and first["half_round_trip_bound_ms"] <= 50
        and last["half_round_trip_bound_ms"] <= 50
        and shift <= 100
    )
    return {
        "guest_minus_host_before_ms": first["guest_minus_host_ms"],
        "guest_minus_host_after_ms": last["guest_minus_host_ms"],
        "offset_shift_ms": round(shift, 3),
        "best_half_round_trip_before_ms": first["half_round_trip_bound_ms"],
        "best_half_round_trip_after_ms": last["half_round_trip_bound_ms"],
        "host_synchronized_before": clock_status(before),
        "host_synchronized_after": clock_status(after),
        "subsecond_timing_qualified": qualified,
    }


def run_tool(*args: str) -> None:
    subprocess.run([sys.executable, *args], check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--preflight", type=Path, required=True)
    parser.add_argument("--vbox", type=Path, default=VBOX)
    args = parser.parse_args()
    match = re.fullmatch(r"linux-(N0|N1|S0|S1|S2|S3|S4a|S4b|S5a|S5b)-(0[1-5])", args.run_id)
    if not match or (match.group(2) == "04" and match.group(1) not in ("S0", "S2", "S4b")) or (match.group(2) == "05" and match.group(1) != "S2"):
        parser.error("run_id must be a registered formal case; replicate 04 is reserved for S0/S2/S4b and 05 for S2")
    scenario = match.group(1)
    lifecycle = scenario in ("S3", "S4a", "S4b", "S5a", "S5b")
    run_dir = PROJECT / "results" / "lifecycle-study" / args.run_id
    if not run_dir.is_dir():
        parser.error(f"run directory missing: {run_dir}")
    baseline = read_json(BASELINE)
    preflight = read_json(args.preflight)
    if (baseline["new_baseline_uuid"] != "d136ee20-41b8-4c48-98f7-f6700fb2500a"):
        parser.error("v3 baseline record has an unexpected UUID")
    if (not preflight.get("ready_for_first_formal_run")
            or preflight.get("baseline_uuid") != baseline["new_baseline_uuid"]
            or not preflight.get("checks", {}).get("automatic_apt_control")
            or not preflight.get("checks", {}).get("baseline_disk_chain_record")
            or preflight.get("details", {}).get("baseline_disk_chain_sha256") != sha256(BASELINE_CHAIN)):
        parser.error("selected preflight did not qualify v3")
    if not args.vbox.is_file():
        parser.error(f"VM configuration missing: {args.vbox}")
    with REGISTER.open(newline="", encoding="utf-8-sig") as stream:
        rows = list(csv.DictReader(stream))
    selected = [row for row in rows if row["run_id"] == args.run_id]
    if len(selected) != 1 or selected[0]["scenario_id"] != scenario:
        parser.error("run ID is missing or duplicated in register")
    if selected[0]["status"] not in ("planned", "invalid"):
        parser.error(f"register status is already {selected[0]['status']}")

    verify_path = run_dir / "verification.json"
    if not verify_path.exists():
        verifier = "verify_linux_lifecycle.py" if lifecycle else "verify_linux_rehearsal.py"
        run_tool(str(PROJECT / "scripts" / verifier),
                 args.run_id, "--vbox", str(args.vbox), "--output", str(verify_path))
    verification = read_json(verify_path)
    if (verification["run_id"] != args.run_id
            or verification["scenario_id"] != scenario
            or verification["rehearsal_only"]
            or not verification["all_checks_passed"]):
        raise ValueError("scenario or evidence verification did not pass")
    post_uuid = verification["post_snapshot_uuid"]
    if not post_uuid:
        raise ValueError("post-run snapshot UUID is absent")

    chain_path = run_dir / "disk-chain.json"
    if not chain_path.exists():
        run_tool(str(PROJECT / "scripts" / "hash_vbox_snapshot_chain.py"),
                 "--vbox", str(args.vbox), "--snapshot", f"{args.run_id}-post",
                 "--output", str(chain_path))
    chain = read_json(chain_path)
    if (chain["snapshot_uuid"] != post_uuid or chain["metadata_only"]
            or not chain["chain_root_to_snapshot"]
            or any(not item["sha256"] for item in chain["chain_root_to_snapshot"])):
        raise ValueError("post-run VDI chain is incomplete or does not match the snapshot")
    baseline_chain = read_json(BASELINE_CHAIN)
    if (baseline_chain["snapshot_uuid"] != baseline["new_baseline_uuid"]
            or baseline_chain["metadata_only"]):
        raise ValueError("frozen v3 disk-chain record is missing or incomplete")
    parent_chain = baseline_chain["chain_root_to_snapshot"]
    current_chain = chain["chain_root_to_snapshot"]
    if len(current_chain) <= len(parent_chain) or any(
        current[key] != parent[key]
        for current, parent in zip(current_chain, parent_chain)
        for key in ("uuid", "parent_uuid", "sha256")
    ):
        raise ValueError("post-run snapshot does not descend from the frozen v3 disk chain")

    independent = ["run-notes.md"]
    if scenario == "N1":
        independent.append("stimulus.json")
    if scenario in ("S0", "S1", "S2") or lifecycle:
        independent.append("client-setup.json")
    if scenario in ("S1", "S2") or lifecycle:
        independent += ["peer-activation.json", "peer-state.json"]
    if scenario == "S2" or lifecycle:
        independent += [
            f"wg-peer-{args.run_id}/events.jsonl",
            f"wg-peer-{args.run_id}/summary.json",
            f"wg-peer-{args.run_id}/manifest.sha256",
        ]
    if lifecycle:
        independent.append("lifecycle-action.json")
        if scenario == "S5b":
            independent.append("apt-purge.log")
    sources = []
    for relative in independent:
        path = run_dir / relative
        if not path.is_file():
            raise ValueError(f"ground-truth source missing: {relative}")
        sources.append({"path": relative, "sha256": sha256(path), "bytes": path.stat().st_size})
    ground_path = run_dir / "ground-truth-manifest.json"
    ground = {
        "run_id": args.run_id,
        "scenario_id": scenario,
        "evaluator_only": True,
        "sources": sources,
        "note": "Keep stimulus and peer witness records out of wgforensic inputs during blind analysis. Client setup records document actions but are not an independent packet witness.",
    }
    if ground_path.exists():
        if read_json(ground_path) != ground:
            raise ValueError("existing ground-truth manifest differs from current source hashes")
    else:
        ground_path.write_text(json.dumps(ground, indent=2) + "\n", encoding="utf-8")

    clocks = {"client": clock_pair(run_dir, "")}
    if scenario in ("S1", "S2") or lifecycle:
        clocks["peer"] = clock_pair(run_dir, "peer-")
    timing_qualified = all(item["subsecond_timing_qualified"] for item in clocks.values())
    pcap_hash = (verification["main_capture"]["record"]["pcap_sha256"]
                 if lifecycle else verification["pcap"]["sha256"])
    paired_views = None
    if lifecycle:
        paired_views = {}
        for view in ("pre", "post"):
            live_manifest = PROJECT / "vm-data" / f"wg-live-{args.run_id}-{view}" / "manifest.json"
            export_manifest = PROJECT / "vm-data" / f"wg-pilot-{args.run_id}-{view}" / "export-manifest.json"
            paired_views[view] = {
                "live_manifest": str(live_manifest),
                "live_manifest_sha256": sha256(live_manifest),
                "sanitized_export_manifest": str(export_manifest),
                "sanitized_export_manifest_sha256": sha256(export_manifest),
            }
    manifest = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "run_id": args.run_id,
        "scenario_id": scenario,
        "replicate": int(match.group(2)),
        "status": "collected",
        "baseline_snapshot_uuid": baseline["new_baseline_uuid"],
        "preflight_path": str(args.preflight.resolve()),
        "preflight_sha256": sha256(args.preflight),
        "post_snapshot_uuid": post_uuid,
        "verification_path": str(verify_path),
        "verification_sha256": sha256(verify_path),
        "disk_chain_path": str(chain_path),
        "disk_chain_sha256": sha256(chain_path),
        "baseline_disk_chain_sha256": sha256(BASELINE_CHAIN),
        "pcap_sha256": pcap_hash,
        "after_restart_pcap_sha256": (
            verification["after_restart_capture"]["record"]["pcap_sha256"]
            if scenario == "S4b" else None
        ),
        "paired_views": paired_views,
        "ground_truth_manifest": str(ground_path),
        "clock_checks": clocks,
        "subsecond_timing_qualified": timing_qualified,
        "limitations": [
            "No independent accuracy or persistence score has been calculated.",
            "The post snapshot VDI chain remains in VirtualBox; no full clone is implied by its hashes.",
        ],
    }
    manifest_path = run_dir / "run-manifest.json"
    if manifest_path.exists():
        prior = read_json(manifest_path)
        for key in ("run_id", "baseline_snapshot_uuid", "post_snapshot_uuid", "disk_chain_sha256", "pcap_sha256"):
            if prior[key] != manifest[key]:
                raise ValueError(f"existing run manifest differs at {key}")
    else:
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    row = selected[0]
    row.update({
        "status": "collected",
        "baseline_snapshot_id": baseline["new_baseline_uuid"],
        "post_checkpoint_id": post_uuid,
        "pre_checkpoint_id": paired_views["pre"]["live_manifest_sha256"] if lifecycle else "",
        "pcap_sha256": pcap_hash,
        "ground_truth_manifest": str(ground_path.relative_to(PROJECT)).replace("\\", "/"),
        "notes": "run-manifest.json; disk-chain.json; "
                 + ("paired live/export; " if lifecycle else "")
                 + "fine_timing=" + str(timing_qualified).lower(),
    })
    with tempfile.NamedTemporaryFile(
        "w", newline="", encoding="utf-8", dir=REGISTER.parent,
        prefix="run-register-", suffix=".tmp", delete=False,
    ) as stream:
        temp_path = Path(stream.name)
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    os.replace(temp_path, REGISTER)
    print(f"Formal run collected: {run_dir}")
    print(f"Checks: {sum(verification['checks'].values())}/{len(verification['checks'])} passed")
    print(f"Snapshot VDI chain: {chain_path}")
    print(f"Subsecond timing qualified: {timing_qualified}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        print(f"Formal finalization failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
