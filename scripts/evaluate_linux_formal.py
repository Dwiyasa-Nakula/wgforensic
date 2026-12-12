"""Prepare blinded Linux cases, run the frozen CLI, and score fixed claim units.

Evaluator-only files stay outside blind-inputs and analysis. See
docs/formal-linux-scoring-v1.md before using this script.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import secrets
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "results" / "formal-scoring-v1"
INPUTS = BASE / "blind-inputs"
ANALYSIS = BASE / "analysis"
EVALUATOR = BASE / "evaluator"
SPEC = ROOT / "docs" / "formal-linux-scoring-v1.md"
TOOL = ROOT / "wgforensic" / "wgforensic"
CLAIMS = ("package_installed", "config_present", "handshake_initiation",
          "handshake_response", "tunnel_transport")
NETWORK = set(CLAIMS[2:])
LIFECYCLE = {"S3", "S4a", "S4b", "S5a", "S5b"}
ACTIVE_MAIN = {"S1", "S2", "S3", "S4a", "S4b", "S5a", "S5b"}
TRAFFIC_MAIN = ACTIVE_MAIN - {"S1"}
CLIENT = "192.168.56.10"
PEER = "192.168.56.20"


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def tool_digest() -> str:
    h = hashlib.sha256()
    for path in sorted(TOOL.rglob("*.py")):
        h.update(path.relative_to(ROOT).as_posix().encode())
        h.update(bytes.fromhex(digest(path)))
    return h.hexdigest()


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def register() -> list[dict]:
    with (ROOT / "results" / "run-register.csv").open(newline="", encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh) if r["status"] == "collected"]
    if len(rows) != 30 or len({r["run_id"] for r in rows}) != 30:
        raise ValueError("expected exactly 30 unique collected rows")
    return rows


def copy_export(run_id: str, view: str, destination: Path) -> dict:
    suffix = f"-{view}" if view in ("pre", "post") else ""
    export = ROOT / "vm-data" / f"wg-pilot-{run_id}{suffix}"
    manifest = read_json(export / "export-manifest.json")
    evidence = destination / "evidence"
    copied = []
    for item in manifest["files"]:
        rel = Path(item["export_path"])
        if rel.parts[0] != "evidence" or ".." in rel.parts:
            raise ValueError(f"unsafe export path: {rel}")
        source = export / rel
        if digest(source) != item["export_sha256"]:
            raise ValueError(f"export hash mismatch: {source}")
        target = destination / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        if digest(target) != item["export_sha256"]:
            raise ValueError(f"copied export hash mismatch: {target}")
        copied.append({"path": rel.as_posix(), "sha256": item["export_sha256"]})
    if not evidence.is_dir():
        raise ValueError(f"empty export: {export}")
    return {"source_manifest_sha256": digest(export / "export-manifest.json"), "files": copied}


def copy_capture(run_id: str, after_restart: bool, destination: Path) -> dict:
    run = ROOT / "results" / "lifecycle-study" / run_id
    record_name = "capture-after-restart.json" if after_restart else "capture.json"
    record = read_json(run / record_name)
    source = run / record["pcap_path"]
    if digest(source) != record["pcap_sha256"] or source.stat().st_size != record["pcap_bytes"]:
        raise ValueError(f"capture mismatch: {source}")
    target = destination / "outer.pcap"
    shutil.copy2(source, target)
    if digest(target) != record["pcap_sha256"]:
        raise ValueError(f"copied capture mismatch: {target}")
    return {"sha256": record["pcap_sha256"], "bytes": record["pcap_bytes"],
            "start_utc": record["trace_start_utc"], "stop_utc": record["trace_stop_utc"]}


def prepare() -> None:
    if BASE.exists():
        raise ValueError(f"scoring folder already exists; preserve it: {BASE}")
    if not SPEC.is_file():
        raise ValueError("scoring specification missing")
    rows = register()
    lock = {"created_utc": datetime.now(timezone.utc).isoformat(),
            "spec_sha256": digest(SPEC), "evaluation_script_sha256": digest(Path(__file__)),
            "tool_source_sha256": tool_digest(), "register_sha256": digest(ROOT / "results" / "run-register.csv"),
            "tool_version": "0.1.0", "planned_main": 30, "planned_post": 15}
    EVALUATOR.mkdir(parents=True)
    INPUTS.mkdir(parents=True)
    write_json(EVALUATOR / "lock.json", lock)
    mapping = []
    for row in rows:
        run_id, scenario = row["run_id"], row["scenario_id"]
        for view in ("main", "post") if scenario in LIFECYCLE else ("main",):
            token = "case-" + secrets.token_hex(8)
            dest = INPUTS / token
            dest.mkdir()
            export_view = ("pre" if view == "main" else "post") if scenario in LIFECYCLE else "single"
            exported = copy_export(run_id, export_view, dest)
            capture = (copy_capture(run_id, view == "post", dest)
                       if view == "main" or (view == "post" and scenario == "S4b") else None)
            mapping.append({"case_id": token, "run_id": run_id, "scenario_id": scenario,
                            "view": view, "export": exported, "capture": capture})
    write_json(EVALUATOR / "mapping.json", mapping)
    print(f"Prepared {len(mapping)} anonymous input views; mapping is evaluator-only.")


def verify_lock() -> list[dict]:
    lock = read_json(EVALUATOR / "lock.json")
    if digest(SPEC) != lock["spec_sha256"] or digest(Path(__file__)) != lock["evaluation_script_sha256"]:
        raise ValueError("scoring specification or evaluation script changed since preparation")
    if tool_digest() != lock["tool_source_sha256"]:
        raise ValueError("tool source changed since preparation")
    if digest(ROOT / "results" / "run-register.csv") != lock["register_sha256"]:
        raise ValueError("run register changed since preparation")
    return read_json(EVALUATOR / "mapping.json")


def verify_input(entry: dict) -> None:
    folder = INPUTS / entry["case_id"]
    expected = {f["path"] for f in entry["export"]["files"]}
    actual = {p.relative_to(folder).as_posix() for p in (folder / "evidence").rglob("*") if p.is_file()}
    if actual != expected:
        raise ValueError(f"unexpected evidence file in {entry['case_id']}")
    for item in entry["export"]["files"]:
        if digest(folder / item["path"]) != item["sha256"]:
            raise ValueError(f"input file changed: {entry['case_id']}/{item['path']}")
    pcap = folder / "outer.pcap"
    if entry["capture"] is None:
        if pcap.exists():
            raise ValueError(f"unexpected PCAP in {entry['case_id']}")
    elif not pcap.is_file() or digest(pcap) != entry["capture"]["sha256"]:
        raise ValueError(f"input PCAP changed: {entry['case_id']}")


def analyze() -> None:
    mapping = verify_lock()
    if ANALYSIS.exists():
        raise ValueError(f"analysis folder already exists; preserve it: {ANALYSIS}")
    ANALYSIS.mkdir()
    log = []
    for i, entry in enumerate(mapping, 1):
        verify_input(entry)
        modes = ("filesystem", "pcap", "combined") if entry["view"] == "main" else (
            ("filesystem", "pcap") if entry["capture"] else ("filesystem",))
        for mode in modes:
            output = ANALYSIS / entry["case_id"] / mode
            cmd = [sys.executable, "-m", "wgforensic", "analyze", "--case-id", entry["case_id"],
                   "--evidence-note", "Sanitized selected-source export; not a disk image.",
                   "--output", str(output)]
            if mode in ("filesystem", "combined"):
                cmd += ["--root", str(INPUTS / entry["case_id"] / "evidence")]
            if mode in ("pcap", "combined"):
                cmd += ["--pcap", str(INPUTS / entry["case_id"] / "outer.pcap")]
            start = time.monotonic()
            proc = subprocess.run(cmd, cwd=ROOT / "wgforensic", text=True, capture_output=True)
            item = {"case_id": entry["case_id"], "mode": mode, "exit_code": proc.returncode,
                    "wall_seconds": round(time.monotonic() - start, 3), "stdout": proc.stdout,
                    "stderr": proc.stderr}
            log.append(item)
            write_json(ANALYSIS / "execution-log.json", log)
            if proc.returncode or not (output / "case.json").is_file():
                raise RuntimeError(f"analysis failed for {entry['case_id']} {mode}: {proc.stderr}")
        print(f"Analyzed {i}/{len(mapping)} anonymous views", flush=True)
    write_json(ANALYSIS / "completion.json", {"views": len(mapping), "invocations": len(log),
                                               "all_succeeded": True,
                                               "completed_utc": datetime.now(timezone.utc).isoformat()})


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def network_finding(f: dict, claim: str, start: datetime, stop: datetime) -> bool:
    if f.get("category") != "network" or not f.get("timestamp"):
        return False
    title, data = f.get("title", ""), f.get("data") or {}
    timestamp = parse_time(f["timestamp"])
    if not start - timedelta(seconds=1) <= timestamp <= stop + timedelta(seconds=1):
        return False
    if claim == "handshake_initiation":
        return (title.startswith("WireGuard handshake initiation observed")
                and data.get("source_ip") == CLIENT and data.get("destination_ip") == PEER
                and data.get("destination_port") == 51820)
    if claim == "handshake_response":
        return (title.startswith("WireGuard handshake response observed")
                and data.get("source_ip") == PEER and data.get("destination_ip") == CLIENT
                and data.get("source_port") == 51820 and "correlated_initiation_packet" in data)
    if claim == "tunnel_transport":
        return (title.startswith("WireGuard transport packets observed")
                and ((data.get("source_ip") == CLIENT and data.get("destination_ip") == PEER
                      and data.get("destination_port") == 51820)
                     or (data.get("source_ip") == PEER and data.get("destination_ip") == CLIENT
                         and data.get("source_port") == 51820))
                and data.get("count", 0) > 0)
    return False


def predicted(case: dict, entry: dict, claim: str) -> bool:
    findings = case.get("findings", [])
    if claim == "package_installed":
        return any(f.get("method") == "dpkg status parser" and
                   (f.get("data") or {}).get("package") == "wireguard-tools" and
                   (f.get("data") or {}).get("status") == "install ok installed" and
                   (f.get("data") or {}).get("version") == "1.0.20210914-1ubuntu4"
                   for f in findings)
    if claim == "config_present":
        return any(f.get("category") == "config" and
                   f.get("source") == "/etc/wireguard/wg0.conf" and
                   f.get("method") == "wg-quick config parser" and
                   not (f.get("data") or {}).get("deleted") for f in findings)
    capture = entry["capture"]
    if capture is None:
        raise ValueError("network claim without capture")
    return any(network_finding(f, claim, parse_time(capture["start_utc"]),
                               parse_time(capture["stop_utc"])) for f in findings)


def truth(entry: dict, claim: str) -> bool:
    s, view = entry["scenario_id"], entry["view"]
    if claim == "package_installed":
        return s not in {"N0", "N1"} and not (view == "post" and s == "S5b")
    if claim == "config_present":
        return s not in {"N0", "N1"} and not (view == "post" and s == "S5a")
    if view == "post":
        return False  # Only S4b post-restart network segments are eligible.
    if claim in {"handshake_initiation", "handshake_response"}:
        return s in ACTIVE_MAIN
    return s in TRAFFIC_MAIN


def score() -> None:
    mapping = verify_lock()
    completion = read_json(ANALYSIS / "completion.json")
    if not completion.get("all_succeeded") or completion.get("views") != 45:
        raise ValueError("all blinded analyses must finish before scoring")
    if (EVALUATOR / "claim-units.csv").exists():
        raise ValueError("scores already exist; preserve the original series")
    units = []
    for entry in mapping:
        run = ROOT / "results" / "lifecycle-study" / entry["run_id"]
        verification = read_json(run / "verification.json")
        if verification["run_id"] != entry["run_id"] or not verification["all_checks_passed"]:
            raise ValueError(f"ground-truth witness failed: {entry['run_id']}")
        view, s = entry["view"], entry["scenario_id"]
        modes = ("filesystem", "pcap", "combined") if view == "main" else (
            ("filesystem", "pcap") if entry["capture"] else ("filesystem",))
        for mode in modes:
            case = read_json(ANALYSIS / entry["case_id"] / mode / "case.json")
            if case.get("case_id") != entry["case_id"]:
                raise ValueError(f"case identity mismatch: {entry['case_id']}")
            for claim in CLAIMS:
                if (claim in NETWORK) != (mode == "pcap") and mode != "combined":
                    continue
                if view == "post" and claim in NETWORK and s != "S4b":
                    continue
                expected = truth(entry, claim)
                observed = predicted(case, entry, claim)
                units.append({"run_id": entry["run_id"], "scenario_id": s,
                              "view": view, "case_id": entry["case_id"], "mode": mode,
                              "claim": claim, "truth": int(expected), "predicted": int(observed),
                              "outcome": "TP" if expected and observed else "FN" if expected else
                              "FP" if observed else "TN"})
    path = EVALUATOR / "claim-units.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(units[0]))
        writer.writeheader()
        writer.writerows(units)
    groups: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for unit in units:
        groups[(unit["view"], unit["mode"], unit["claim"])].append(unit)
    metrics = []
    for (view, mode, claim), group in sorted(groups.items()):
        count = {k: sum(u["outcome"] == k for u in group) for k in ("TP", "FP", "FN", "TN")}
        tp, fp, fn, tn = (count[k] for k in ("TP", "FP", "FN", "TN"))
        metrics.append({"view": view, "mode": mode, "claim": claim, "units": len(group), **count,
                        "precision": tp / (tp + fp) if tp + fp else None,
                        "recall": tp / (tp + fn) if tp + fn else None,
                        "false_positive_rate": fp / (fp + tn) if fp + tn else None})
    write_json(EVALUATOR / "metrics.json", {"spec_sha256": digest(SPEC),
                                            "tool_source_sha256": tool_digest(),
                                            "case_views": len(mapping), "scored_units": len(units),
                                            "metrics": metrics})
    print(f"Scored {len(units)} claim units across source modes and views.")


def lifecycle() -> None:
    mapping = verify_lock()
    rows = []
    for entry in mapping:
        if entry["view"] != "post":
            continue
        run_id, s = entry["run_id"], entry["scenario_id"]
        run = ROOT / "results" / "lifecycle-study" / run_id
        v = read_json(run / "verification.json")
        manifest = read_json(run / "run-manifest.json")
        chain = read_json(run / "disk-chain.json")
        if not v["all_checks_passed"] or not manifest["post_snapshot_uuid"]:
            raise ValueError(f"lifecycle record invalid: {run_id}")
        rows.append({"run_id": run_id, "scenario_id": s,
                     "pre_wg0": int(v["pre_live"]["wg0"]), "post_wg0": int(v["post_live"]["wg0"]),
                     "pre_package": int(bool(v["pre_export"]["package_version"])),
                     "post_package": int(bool(v["post_export"]["package_version"])),
                     "pre_config": int(v["pre_export"]["config_present"]),
                     "post_config": int(v["post_export"]["config_present"]),
                     "post_snapshot_uuid": manifest["post_snapshot_uuid"],
                     "disk_chain_record_sha256": manifest["disk_chain_sha256"],
                     "disk_content_extracted": 0})
    if len(rows) != 15:
        raise ValueError("expected 15 lifecycle pairs")
    path = EVALUATOR / "lifecycle-inventory.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(sorted(rows, key=lambda r: r["run_id"]))
    summary = {}
    for s in sorted(LIFECYCLE):
        group = [r for r in rows if r["scenario_id"] == s]
        summary[s] = {"pairs": len(group), **{key: sum(r[key] for r in group)
                         for key in ("pre_wg0", "post_wg0", "pre_package", "post_package",
                                     "pre_config", "post_config", "disk_content_extracted")}}
    write_json(EVALUATOR / "lifecycle-summary.json", {"paired_live_and_export": summary,
                    "post_snapshots_with_chain_records": len(rows),
                    "post_disk_artifact_content_analyzed": 0,
                    "note": "Snapshot-chain integrity is separate from post-mortem content extraction."})
    print("Recorded 15 paired live/export comparisons and 15 separate post-snapshot records.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "analyze", "score", "lifecycle"))
    args = parser.parse_args()
    {"prepare": prepare, "analyze": analyze, "score": score, "lifecycle": lifecycle}[args.command]()


if __name__ == "__main__":
    main()
