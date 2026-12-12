"""Score current disk artifacts against verified lifecycle action records.

The disk extraction stays separate from live/export scoring. Package history
is assessed as a retained log artifact, not proof of current installation.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "results/formal-disk-analysis-v1"
OBS = BASE / "observations.json"
OUT = BASE / "score.json"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    if OUT.exists():
        raise FileExistsError(OUT)
    source = json.loads(OBS.read_text())
    if source["run_count"] != 15:
        raise ValueError("expected all 15 lifecycle snapshots")
    confusion = {"config_present": Counter(), "package_installed": Counter()}
    scenario = defaultdict(lambda: Counter())
    rows = []
    for row in source["rows"]:
        run_id, stage = row["run_id"], row["scenario_id"]
        folder = ROOT / "results/lifecycle-study" / run_id
        action_path = folder / "lifecycle-action.json"
        action = json.loads(action_path.read_text(encoding="utf-8-sig")) \
            if action_path.exists() else None
        if stage in ("S3", "S5a", "S5b"):
            if action is None or action["success"] is not True \
                    or action["scenario_id"] != stage:
                raise ValueError(f"unverified lifecycle action: {run_id}")
            truth_package = action["after"]["wireguard_package"] is not None
            truth_config = action["after"]["file_presence"]["/etc/wireguard/wg0.conf"]
            truth_source = "successful lifecycle-action.json after-state"
        else:
            if action is None or action.get("success") is not True \
                    or action.get("scenario_id") != stage \
                    or action.get("before_boot_id") == action.get("after_boot_id"):
                raise ValueError(f"unverified reboot/restart record: {run_id}")
            # The restart record proves a boot change but has no package/file
            # after-state. The paired post export supplies that reference.
            export = json.loads((ROOT / "vm-data" / f"wg-pilot-{run_id}-post"
                                 / "export-manifest.json").read_text())
            truth_config = any(x["source"] == "/etc/wireguard/wg0.conf"
                               for x in export["files"])
            status_export = ROOT / "vm-data" / f"wg-pilot-{run_id}-post" \
                / "evidence/var/lib/dpkg/status"
            status_text = status_export.read_text(encoding="utf-8", errors="replace")
            truth_package = any(
                "Package: wireguard-tools\n" in stanza and
                "Status: install ok installed\n" in stanza
                for stanza in status_text.split("\n\n"))
            truth_source = "verified paired post live export checkpoint"
        observations = row["observations"]
        observed_config = observations["/etc/wireguard/wg0.conf"]["present"]
        observed_package = observations["/var/lib/dpkg/status"]["wireguard_tools_installed"]
        for claim, observed, truth in (
            ("config_present", observed_config, truth_config),
            ("package_installed", observed_package, truth_package),
        ):
            outcome = "TP" if observed and truth else "FP" if observed else \
                "FN" if truth else "TN"
            confusion[claim][outcome] += 1
        if not all(x["matches_live_export_source"] for x in observations.values()):
            raise ValueError(f"selected disk/export source mismatch: {run_id}")
        # Plain exported logs were byte-for-byte matched to their disk files.
        # Read only those matching copies to classify log artifacts.
        export_folder = ROOT / "vm-data" / f"wg-pilot-{run_id}-post" / "evidence"
        dpkg_path = export_folder / "var/log/dpkg.log"
        apt_path = export_folder / "var/log/apt/history.log"
        if digest(dpkg_path) != observations["/var/log/dpkg.log"]["sha256"] \
                or digest(apt_path) != observations["/var/log/apt/history.log"]["sha256"]:
            raise ValueError(f"disk log does not match exported witness: {run_id}")
        dpkg = dpkg_path.read_text(encoding="utf-8", errors="replace")
        apt = apt_path.read_text(encoding="utf-8", errors="replace")
        log_events = {
            "dpkg_install": bool(re.search(r"(?m)^\S+ \S+ install wireguard-tools:amd64 ", dpkg)),
            "dpkg_remove": bool(re.search(r"(?m)^\S+ \S+ remove wireguard-tools:amd64 ", dpkg)),
            "dpkg_purge": bool(re.search(r"(?m)^\S+ \S+ purge wireguard-tools:amd64 ", dpkg)),
            "apt_install": bool(re.search(r"(?m)^Install: wireguard-tools:amd64 ", apt)),
            "apt_purge": bool(re.search(r"(?m)^Purge: wireguard-tools:amd64 ", apt)),
        }
        scenario[stage]["runs"] += 1
        scenario[stage]["config_present"] += observed_config
        scenario[stage]["package_installed"] += observed_package
        for key, present in log_events.items():
            scenario[stage][key] += present
        rows.append({"run_id": run_id, "scenario_id": stage,
                     "snapshot_uuid": row["snapshot_uuid"],
                     "ground_truth_source": truth_source,
                     "truth": {"config_present": truth_config,
                               "package_installed": truth_package},
                     "disk": {"config_present": observed_config,
                              "package_installed": observed_package,
                              "log_events": log_events}})
    if any(sum(c.values()) != 15 for c in confusion.values()):
        raise ValueError("claim denominators differ from 15")
    result = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "unit": "one post-run powered-off snapshot, one current disk artifact claim",
        "population": 15,
        "truth_sources": "successful action after-state for S3/S5a/S5b; verified paired post export for S4a/S4b",
        "metrics": {key: {**{k: counts[k] for k in ("TP", "FP", "FN", "TN")},
            "precision": counts["TP"] / (counts["TP"] + counts["FP"])
                if counts["TP"] + counts["FP"] else None,
            "recall": counts["TP"] / (counts["TP"] + counts["FN"])
                if counts["TP"] + counts["FN"] else None,
            "false_positive_rate": counts["FP"] / (counts["FP"] + counts["TN"])
                if counts["FP"] + counts["TN"] else None}
            for key, counts in confusion.items()},
        "scenario_summary": {key: dict(values) for key, values in sorted(scenario.items())},
        "selected_path_concordance": {
            "matching": sum(v["matches_live_export_source"] for row in source["rows"]
                            for v in row["observations"].values()),
            "tested": sum(len(row["observations"]) for row in source["rows"]),
        },
        "rows": rows,
        "limits": [
            "Current allocated files only; no deleted-entry carving, journal replay, or full ext4 integrity examination.",
            "Post-export reference and post-snapshot disk are temporally close and not fully independent populations.",
            "Package history log entries show past events, not current package state or tunnel use.",
            "The disk reader was independently checked against 7-Zip for five selected files on a prior derived LV image.",
        ],
    }
    OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for claim, counts in result["metrics"].items():
        print(f"{claim}: TP={counts['TP']} TN={counts['TN']} "
              f"FP={counts['FP']} FN={counts['FN']}")
    print(f"Selected path concordance: {result['selected_path_concordance']}")


if __name__ == "__main__":
    main()
