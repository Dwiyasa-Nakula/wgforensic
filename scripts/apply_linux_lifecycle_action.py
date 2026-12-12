#!/usr/bin/env python3
"""Apply one declared post-S2 action inside the disposable Ubuntu client.

Run as root after a matched pre-action live collection. The action record
contains paths and state, never key contents.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

CONFIG = Path("/etc/wireguard/wg0.conf")
KEY = Path("/etc/wireguard/client.key")
PUBLIC = Path("/etc/wireguard/client.pub")
DECLARED_FILES = (CONFIG, KEY, PUBLIC)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def command(*args: str, env: dict[str, str] | None = None) -> dict:
    result = subprocess.run(args, text=True, capture_output=True, env=env, check=False)
    return {
        "argv": list(args),
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def state() -> dict:
    link = command("ip", "link", "show", "dev", "wg0")
    package = command("dpkg-query", "-W", "-f=${Status}\t${Version}", "wireguard-tools")
    return {
        "observed_utc": utc_now(),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "wg0_link_present": link["exit_code"] == 0,
        "wireguard_package": (
            package["stdout"].strip()
            if package["exit_code"] == 0 and package["stdout"].startswith("install ok installed\t")
            else None
        ),
        "file_presence": {str(path): path.is_file() for path in DECLARED_FILES},
    }


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=("S3", "S5a", "S5b"))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run under sudo in the disposable client VM")
    if not args.output.is_absolute() or args.output.parent != Path("/tmp"):
        parser.error("output must be a direct child of /tmp")
    if not args.output.name.startswith("wg-lifecycle-action-linux-") or args.output.suffix != ".json":
        parser.error("output must use a formal linux-* run ID")
    if args.output.exists():
        parser.error(f"output already exists: {args.output}")
    before = state()
    record = {
        "scenario_id": args.scenario,
        "started_utc": utc_now(),
        "before": before,
        "actions": [],
        "after": None,
        "success": False,
        "note": "Lab client action record; no private key material was read or exported.",
    }
    try:
        if not before["wg0_link_present"]:
            raise RuntimeError("wg0 was not active before the lifecycle action")
        if before["wireguard_package"] != "install ok installed\t1.0.20210914-1ubuntu4":
            raise RuntimeError("the pinned WireGuard package is absent or changed")
        if not all(before["file_presence"].values()):
            raise RuntimeError("one or more declared configuration files are absent")
        down = command("wg-quick", "down", "wg0")
        record["actions"].append(down)
        if down["exit_code"] != 0:
            raise RuntimeError("wg-quick down failed")
        if args.scenario == "S5a":
            deletion = {"argv": ["unlink", *(str(path) for path in DECLARED_FILES)], "deleted": []}
            record["actions"].append(deletion)
            for path in DECLARED_FILES:
                path.unlink()
                deletion["deleted"].append(str(path))
        if args.scenario == "S5b":
            env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
            purge = command("apt-get", "purge", "-y", "wireguard-tools", env=env)
            log = args.output.with_suffix(".apt.log")
            log.write_text(purge["stdout"] + purge["stderr"], encoding="utf-8")
            os.chmod(log, 0o644)
            record["actions"].append({
                "argv": purge["argv"],
                "exit_code": purge["exit_code"],
                "log_path": str(log),
                "log_sha256": sha256(log),
                "log_bytes": log.stat().st_size,
            })
            if purge["exit_code"] != 0:
                raise RuntimeError("pinned package purge failed")
        after = state()
        record["after"] = after
        expected_files = args.scenario != "S5a"
        expected_package = args.scenario != "S5b"
        if after["wg0_link_present"]:
            raise RuntimeError("wg0 remains active after the action")
        if any(present != expected_files for present in after["file_presence"].values()):
            raise RuntimeError("post-action file presence does not match the declared scenario")
        if bool(after["wireguard_package"]) != expected_package:
            raise RuntimeError("post-action package state does not match the declared scenario")
        record["success"] = True
    except (OSError, RuntimeError) as exc:
        record["error"] = str(exc)
    finally:
        record["ended_utc"] = utc_now()
        args.output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        os.chmod(args.output, 0o644)
    print(f"Lifecycle action record: {args.output}; success: {record['success']}")
    return 0 if record["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
