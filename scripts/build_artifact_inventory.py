"""Create a path-level, redacted index of the preserved VPN lab artifacts."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results/complete-artifact-report-20261112"


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


rows: list[dict[str, str | int]] = []


def add(view: str, run: str, artifact: str, host: Path | str,
        guest: str = "", sha: str = "", size: str | int = "",
        record: Path | str = "", note: str = "") -> None:
    rows.append({"view": view, "run_id": run, "artifact": artifact,
                 "guest_path": guest, "host_path": str(host.resolve()) if isinstance(host, Path) else str(host),
                 "sha256_recorded": sha, "bytes_recorded": size,
                 "record_path": str(record.resolve()) if isinstance(record, Path) else str(record),
                 "note": note})


register = list(csv.DictReader((ROOT / "results/run-register.csv").open(newline="", encoding="utf-8-sig")))
valid = [r for r in register if r["status"] == "collected"]
disk_rows = {r["run_id"]: r for r in read(ROOT / "results/formal-disk-analysis-v1/observations.json")["rows"]}
for row in valid:
    run = row["run_id"]
    run_root = ROOT / "results/lifecycle-study" / run
    run_manifest = read(run_root / "run-manifest.json")
    for filename in ("outer.pcap", "outer-before-restart.pcap", "outer-after-restart.pcap", "verification.json",
                     "run-manifest.json", "disk-chain.json"):
        path = run_root / filename
        if path.is_file():
            digest = (sha256(path) if filename == "outer.pcap" and
                      (run_root / "outer-before-restart.pcap").is_file() else
                      row["pcap_sha256"] if filename in ("outer.pcap", "outer-before-restart.pcap") else
                      run_manifest.get("after_restart_pcap_sha256", "") if filename == "outer-after-restart.pcap" else
                      run_manifest.get("verification_sha256", "") if filename == "verification.json" else
                      run_manifest.get("disk_chain_sha256", "") if filename == "disk-chain.json" else "")
            view = ("capture-stub" if filename == "outer.pcap" and
                    (run_root / "outer-before-restart.pcap").is_file() else
                    "network" if filename.endswith(".pcap") else "provenance")
            add(view, run, filename, path, sha=digest, size=path.stat().st_size,
                record=run_root / "run-manifest.json")
    already = {"outer.pcap", "outer-before-restart.pcap", "outer-after-restart.pcap", "verification.json",
               "run-manifest.json", "disk-chain.json"}
    for path in run_root.iterdir():
        if not path.is_file() or path.name in already:
            continue
        view = ("evaluator-only" if "ground-truth" in path.name else
                "peer-witness" if path.name.startswith("peer-") else
                "clock" if "clock" in path.name else
                "lifecycle-action" if "action" in path.name or "purge" in path.name else
                "provenance")
        add(view, run, path.name, path,
            sha=sha256(path),
            size=path.stat().st_size, record=run_root / "run-manifest.json",
            note="indexed file hash; evaluator-only files excluded from analyzer input" if view == "evaluator-only"
                 else "indexed file hash")
    for peer_dir in run_root.glob("wg-peer-*"):
        if peer_dir.is_dir():
            for path in peer_dir.rglob("*"):
                if path.is_file():
                    add("peer-witness", run, str(path.relative_to(run_root)), path,
                        f"/tmp/{peer_dir.name}/{path.relative_to(peer_dir).as_posix()}",
                        sha256(path),
                        path.stat().st_size, run_root / "run-manifest.json",
                        "controlled peer witness; excluded from analyzer input")
    for suffix in ("", "-pre", "-post"):
        bundle = ROOT / "vm-data" / f"wg-live-{run}{suffix}"
        manifest = bundle / "manifest.json"
        if manifest.is_file():
            add("manifest", run, "manifest.json", manifest,
                f"/tmp/wg-live-{run}{suffix}/manifest.json", sha256(manifest),
                manifest.stat().st_size, manifest, "live bundle file list and recorded hashes")
            for item in read(manifest)["files"]:
                rel = item["path"]
                add("live", run, rel, bundle / rel,
                    f"/tmp/wg-live-{run}{suffix}/{rel}", item.get("sha256", ""),
                    item.get("size", ""), manifest,
                    "post-action" if suffix == "-post" else "pre-action" if suffix else "single checkpoint")
        export = ROOT / "vm-data" / f"wg-pilot-{run}{suffix}"
        export_manifest = export / "export-manifest.json"
        if export_manifest.is_file():
            add("manifest", run, "export-manifest.json", export_manifest,
                sha=sha256(export_manifest), size=export_manifest.stat().st_size,
                record=export_manifest, note="source paths, export paths, hashes and transformations")
            for item in read(export_manifest)["files"]:
                add("live-export", run, item["source"], export / item["export_path"],
                    item["source"], item.get("export_sha256", ""),
                    item.get("source_size", ""), export_manifest,
                    "; ".join(item.get("transforms", [])) or "byte-identical export")
    if run in disk_rows:
        chain_record = run_root / "disk-chain.json"
        chain = read(chain_record)["chain_root_to_snapshot"]
        for item in chain:
            add("post-snapshot-layer", run, "VDI layer", item["path"],
                sha=item.get("sha256", ""), size=item.get("bytes", ""), record=chain_record,
                note="recorded VDI path; use full chain root to snapshot")
        top = chain[-1]["path"]
        obs_record = ROOT / "results/formal-disk-analysis-v1/observations.json"
        for guest, item in disk_rows[run]["observations"].items():
            add("post-snapshot-file", run, guest, top, guest,
                item.get("sha256", ""), item.get("bytes", ""), obs_record,
                "present current allocated file" if item["present"] else "absent from targeted current-file read")

oct_live = ROOT / "vm-data/wg-live-20261030-223905"
add("manifest", "october-wg-pilot", "manifest.json", oct_live / "manifest.json",
    sha=sha256(oct_live / "manifest.json"), size=(oct_live / "manifest.json").stat().st_size,
    record=oct_live / "manifest.json")
for item in read(oct_live / "manifest.json")["files"]:
    add("october-live", "october-wg-pilot", item["path"], oct_live / item["path"],
        f"/tmp/wg-live-20261030-223905/{item['path']}", item.get("sha256", ""),
        item.get("size", ""), oct_live / "manifest.json")

for path, view in ((ROOT / "vm-data/wg-netlab-20261030-223825/traffic.pcap", "october-network"),
                   (ROOT / "vm-data/vmcore-20261030-223841/ubuntu-vmcore.elf", "memory"),
                   (ROOT / "vm-data/disk-images/ubuntu-offline-20261030-155319.vdi", "october-post")):
    if path.is_file():
        if view == "memory":
            record = ROOT / "vm-data/vmcore-20261030-223841/manifest.json"
            digest = read(record)["core_sha256"]
        elif view == "october-post":
            record = ROOT / "vm-data/disk-images/ubuntu-offline-20261030-155319.manifest.json"
            digest = read(record)["destination_sha256"]
        else:
            record = ROOT / "vm-data/wg-netlab-20261030-223825/ground-truth.json"
            digest = read(record)["capture_sha256"]
        add(view, "october-wg-pilot", path.name, path, sha=digest,
            size=path.stat().st_size, record=record)

rosen = ROOT / "vm-data/wg-rosenpass-20261103-234948"
add("manifest", "rosenpass-20261103-234948", "manifest.json", rosen / "manifest.json",
    sha=sha256(rosen / "manifest.json"), size=(rosen / "manifest.json").stat().st_size,
    record=rosen / "manifest.json")
for item in read(rosen / "manifest.json")["files"]:
    add("rosenpass-pilot", "rosenpass-20261103-234948", item["path"], rosen / item["path"],
        sha=item.get("sha256", ""), size=item.get("size", ""), record=rosen / "manifest.json")

OUT.mkdir(parents=True, exist_ok=True)
target = OUT / "artifact-paths.csv"
with target.open("w", newline="", encoding="utf-8") as handle:
    writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
summary = {"valid_formal_runs": len(valid), "invalid_runs_excluded": len(register) - len(valid),
           "indexed_artifact_rows": len(rows), "views": {v: sum(r["view"] == v for r in rows)
                                                    for v in sorted({r["view"] for r in rows})}}
(OUT / "inventory-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
print(target)
