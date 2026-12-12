#!/usr/bin/env python3
"""Record the complete VDI parent chain of a VirtualBox snapshot or powered-off VM."""

from __future__ import annotations

import argparse
import hashlib
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

NS = {"v": "http://www.virtualbox.org/"}


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vbox", type=Path, required=True)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--snapshot")
    selection.add_argument("--current-powered-off", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--metadata-only", action="store_true")
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error(f"output already exists: {args.output}")
    if not args.vbox.is_file():
        parser.error(f"VM configuration missing: {args.vbox}")
    config_sha256 = digest(args.vbox)
    tree = ET.parse(args.vbox)
    machine = tree.find(".//v:Machine", NS)
    if machine is None:
        parser.error("VM configuration has no Machine element")
    log = args.vbox.parent / "Logs" / "VBox.log"
    if args.current_powered_off:
        states = [line.strip() for line in log.read_text(encoding="utf-8", errors="replace").splitlines()
                  if "Console: Machine state changed to" in line]
        if not states or not states[-1].endswith("'PoweredOff'"):
            parser.error("current-disk acquisition requires a PoweredOff state in the host VM log")
        attachment = machine
        snapshot_uuid = None
    else:
        matches = [item for item in machine.findall(".//v:Snapshot", NS) if item.get("name") == args.snapshot]
        if len(matches) != 1:
            parser.error(f"expected one snapshot named {args.snapshot}, found {len(matches)}")
        attachment = matches[0]
        snapshot_uuid = (attachment.get("uuid") or "").strip("{}")
    images = []
    # Snapshot elements contain their child snapshots. Restrict this lookup to
    # the selected snapshot's own hardware or descendants pollute the chain.
    for controller in attachment.findall("v:Hardware/v:StorageControllers/v:StorageController", NS):
        for device in controller.findall("v:AttachedDevice", NS):
            if device.get("type") != "HardDisk":
                continue
            image = device.find("v:Image", NS)
            if image is not None:
                images.append((controller.get("name"), image.get("uuid")))
    if len(images) != 1 or not images[0][1]:
        parser.error(f"expected one attached hard disk, found {images}")

    registry = machine.find("v:MediaRegistry/v:HardDisks", NS)
    if registry is None:
        parser.error("VM configuration has no hard-disk registry")
    disk_by_uuid: dict[str, tuple[ET.Element, str | None]] = {}

    def index_disk(element: ET.Element, parent_uuid: str | None) -> None:
        uuid = (element.get("uuid") or "").strip("{}")
        if not uuid or uuid in disk_by_uuid:
            parser.error("missing or duplicate media UUID")
        disk_by_uuid[uuid] = (element, parent_uuid)
        for child in element.findall("v:HardDisk", NS):
            index_disk(child, uuid)

    for disk in registry.findall("v:HardDisk", NS):
        index_disk(disk, None)

    current = images[0][1].strip("{}")
    chain = []
    seen = set()
    while current:
        if current in seen or current not in disk_by_uuid:
            parser.error(f"broken or cyclic VDI parent chain at {current}")
        seen.add(current)
        disk, parent = disk_by_uuid[current]
        location = disk.get("location")
        if not location:
            parser.error(f"media {current} has no location")
        path = Path(location)
        if not path.is_absolute():
            path = args.vbox.parent / path
        path = path.resolve(strict=True)
        if not path.is_file():
            parser.error(f"media file missing: {path}")
        stat = path.stat()
        sha256 = None if args.metadata_only else digest(path)
        after = path.stat()
        if (stat.st_size, stat.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            parser.error(f"disk changed during acquisition: {path}")
        chain.append({
            "uuid": current,
            "parent_uuid": parent,
            "path": str(path),
            "bytes": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
            "sha256": sha256,
        })
        current = parent
    chain.reverse()
    if args.current_powered_off:
        if digest(args.vbox) != config_sha256 or any(
            (stat.st_size, stat.st_mtime_ns) != (row["bytes"], row["mtime_ns"])
            for row in chain for stat in [Path(row["path"]).stat()]
        ):
            parser.error("VM configuration or disk state changed during acquisition")
    result = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "vm_config": str(args.vbox.resolve()),
        "vm_config_sha256": config_sha256,
        "machine_uuid": (machine.get("uuid") or "").strip("{}"),
        "snapshot_name": args.snapshot,
        "snapshot_uuid": snapshot_uuid,
        "snapshot_disk_controller": images[0][0],
        "metadata_only": args.metadata_only,
        "chain_root_to_snapshot": chain,
        "note": "Every listed parent VDI is required to reconstruct this snapshot's disk. Hashes identify original source files; do not delete or merge a parent.",
    }
    if args.current_powered_off:
        result.update({
            "acquisition_type": "current_powered_off_disk",
            "powered_off_vm_log": str(log),
            "powered_off_vm_log_entry": states[-1],
            "note": "The current disk attachment was measured while powered off. A named post-run snapshot was not used for this read.",
        })
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
        print(f"Disk chain: {args.output}")
        label = f"snapshot UUID: {snapshot_uuid}" if snapshot_uuid else "current powered-off disk"
        print(f"VDIs: {len(chain)}; {label}")
    else:
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
