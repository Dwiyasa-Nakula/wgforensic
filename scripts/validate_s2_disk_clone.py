#!/usr/bin/env python3
"""Compare selected S2 snapshot files with independently collected live records.

7-Zip reads the derived ext4 LV view. Files are streamed into this process and
never exported to a new directory; the raw WireGuard configuration stays private.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path


PROJECT = Path(__file__).resolve().parent.parent
RUN = PROJECT / "results" / "lifecycle-rehearsal" / "rehearsal-S2-02"
MANIFEST = RUN / "disk-clone-manifest.json"
EXPORT = PROJECT / "vm-data" / "wg-pilot-rehearsal-S2-02" / "export-manifest.json"
OUTPUT = RUN / "disk-clone-validation.json"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    return sha.hexdigest()


def extract(archive: Path, name: str, seven_zip: str) -> bytes:
    result = subprocess.run(
        [seven_zip, "e", "-so", str(archive), name],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"7-Zip could not read {name}: exit {result.returncode}; "
            f"stderr={result.stderr.decode('utf-8', 'replace')[:300]!r}"
        )
    return result.stdout


def main() -> int:
    clone = json.loads(MANIFEST.read_text(encoding="utf-8-sig"))
    export = json.loads(EXPORT.read_text(encoding="utf-8"))
    verified = json.loads((RUN / "verification.json").read_text(encoding="utf-8"))
    if not verified["all_checks_passed"] or clone["source_snapshot_uuid"] != verified["post_snapshot_uuid"]:
        raise RuntimeError("Clone is not tied to the verified S2 post snapshot")
    vdi = Path(clone["clone_vdi"])
    root = vdi.with_name("root-lv.img")
    root_manifest = json.loads(root.with_suffix(".img.manifest.json").read_text(encoding="utf-8"))
    if Path(root_manifest["derived_from_vdi"]).resolve() != vdi.resolve() or Path(root_manifest["derived_file"]).resolve() != root.resolve():
        raise RuntimeError("Root LV view does not derive from this cloned VDI")
    seven_zip = shutil.which("7z") or r"C:\Program Files\7-Zip\7z.exe"
    if not Path(seven_zip).is_file():
        raise RuntimeError("7-Zip is missing")
    source_hash_before = file_digest(vdi)
    source_rows = {row["source"]: row for row in export["files"] if row.get("source_sha256")}
    comparisons: list[dict] = []
    plain_files = [
        "/var/log/apt/history.log",
        "/var/log/dpkg.log",
        "/var/lib/dpkg/status",
        "/etc/timezone",
        "/usr/share/zoneinfo/America/New_York",
    ]
    for source in plain_files:
        data = extract(root, source.lstrip("/"), seven_zip)
        found = digest(data)
        expected = source_rows[source]["source_sha256"]
        comparisons.append({
            "path": source,
            "disk_bytes": len(data),
            "disk_sha256": found,
            "reference_sha256": expected,
            "match": found == expected,
            "reference": "live sanitized export source hash",
        })
    config = extract(root, "etc/wireguard/wg0.conf", seven_zip)
    config_hash = digest(config)
    config_expected = source_rows["/etc/wireguard/wg0.conf"]["source_sha256"]
    peer_key = re.search(rb"(?m)^PublicKey\s*=\s*(\S+)", config)
    peer_key_text = peer_key.group(1).decode("ascii") if peer_key else None
    private_key = re.search(rb"(?m)^PrivateKey\s*=\s*(\S+)", config)
    config_match = config_hash == config_expected and peer_key_text == verified["client_setup"]["peer_public_key"]
    comparisons.append({
        "path": "/etc/wireguard/wg0.conf",
        "disk_bytes": len(config),
        "disk_sha256": config_hash,
        "reference_sha256": config_expected,
        "peer_public_key_matches": peer_key_text == verified["client_setup"]["peer_public_key"],
        "private_key_line_present": private_key is not None,
        "match": config_match,
        "reference": "live export's original source hash; raw content never written",
    })
    for guest, host in [
        ("wg-client-s0-rehearsal-S2-02.json", "client-setup.json"),
        ("wg-client-s1-rehearsal-S2-02.json", "client-handshake.json"),
        ("wg-client-s2-rehearsal-S2-02.json", "client-workload.json"),
    ]:
        disk_data = extract(root, f"tmp/{guest}", seven_zip)
        reference_hash = file_digest(RUN / host)
        found = digest(disk_data)
        comparisons.append({
            "path": f"/tmp/{guest}",
            "disk_bytes": len(disk_data),
            "disk_sha256": found,
            "reference_sha256": reference_hash,
            "match": found == reference_hash,
            "reference": host,
        })
    source_hash_after = file_digest(vdi)
    checks = {
        "clone_vdi_hash_matches_manifest": source_hash_before == clone["clone_vdi_sha256"],
        "clone_vdi_hash_unchanged": source_hash_before == source_hash_after,
        "selected_disk_files_match_live_records": all(item["match"] for item in comparisons),
    }
    record = {
        "method": "7-Zip read-only selected-file extraction from the derived S2 ext4 LV view",
        "source_snapshot_uuid": clone["source_snapshot_uuid"],
        "clone_vdi_sha256_before": source_hash_before,
        "clone_vdi_sha256_after": source_hash_after,
        "selected_file_comparisons": comparisons,
        "checks": checks,
        "all_checks_passed": all(checks.values()),
        "limitations": [
            "Selected-file equality does not validate every VDI block or every filesystem object.",
            "The sparse LV view is derived working data, not original evidence.",
            "The raw WireGuard configuration was handled only in memory; no private-key bytes are written to this result.",
        ],
    }
    serialized = json.dumps(record, indent=2) + "\n"
    secret = private_key.group(1).decode("ascii") if private_key else None
    if secret and secret in serialized:
        raise RuntimeError("Validation report would include the private key")
    OUTPUT.write_text(serialized, encoding="utf-8")
    print(f"Disk clone validation: {OUTPUT}")
    print(f"Selected files: {sum(item['match'] for item in comparisons)}/{len(comparisons)} match")
    print(f"Checks: {sum(checks.values())}/{len(checks)} passed")
    return 0 if record["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
