"""Read selected post-run artifacts through immutable VDI parent chains.

This is a narrow read-only ext4 reader for the study's GPT -> one-PV linear
LVM -> ext4 layout. It does not replay the journal or recover deleted inodes.
Only presence, size, hashes, and package status are written; raw file bytes
(including the WireGuard private key) remain in process memory.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import struct
import uuid
from datetime import datetime, timezone
from pathlib import Path

from materialize_root_lv import geometry


ROOT = Path(__file__).resolve().parents[1]
STUDY = ROOT / "results/lifecycle-study"
OUT = ROOT / "results/formal-disk-analysis-v1"
SCENARIOS = ("S3", "S4a", "S4b", "S5a", "S5b")
TARGETS = (
    "/etc/wireguard/wg0.conf",
    "/var/lib/dpkg/status",
    "/var/log/dpkg.log",
    "/var/log/apt/history.log",
    "/etc/timezone",
)


class VdiLayer:
    def __init__(self, row: dict):
        self.path = Path(row["path"])
        stat = self.path.stat()
        if stat.st_size != row["bytes"] or stat.st_mtime_ns != row["mtime_ns"]:
            raise ValueError(f"VDI size/mtime differs from chain record: {self.path}")
        self.file = self.path.open("rb")
        head = self.file.read(512)
        if len(head) != 512 or struct.unpack_from("<I", head, 0x40)[0] != 0xBEDA107F:
            raise ValueError(f"invalid VDI header: {self.path}")
        self.image_type = struct.unpack_from("<I", head, 0x4C)[0]
        self.uuid = str(uuid.UUID(bytes_le=head[0x188:0x198]))
        self.parent_uuid = str(uuid.UUID(bytes_le=head[0x1A8:0x1B8]))
        if self.uuid.lower() != row["uuid"].lower():
            raise ValueError(f"VDI UUID differs from chain record: {self.path}")
        if row["parent_uuid"] and self.parent_uuid.lower() != row["parent_uuid"].lower():
            raise ValueError(f"VDI parent UUID differs from chain record: {self.path}")
        self.map_offset, self.data_offset = struct.unpack_from("<II", head, 0x154)
        self.logical_size = struct.unpack_from("<Q", head, 0x170)[0]
        self.block_size = struct.unpack_from("<I", head, 0x178)[0]
        self.block_extra = struct.unpack_from("<I", head, 0x17C)[0]
        self.block_count, self.allocated_count = struct.unpack_from("<II", head, 0x180)
        if self.block_size != 1048576 or self.block_extra != 0 \
                or self.image_type not in (1, 4):
            raise ValueError(f"unsupported VDI geometry: {self.path}")
        if self.map_offset + self.block_count * 4 > self.data_offset:
            raise ValueError(f"VDI map overlaps data: {self.path}")
        self.file.seek(self.map_offset)
        self.block_map = self.file.read(self.block_count * 4)
        if len(self.block_map) != self.block_count * 4:
            raise ValueError(f"short VDI block map: {self.path}")

    def pointer(self, block: int) -> int:
        return struct.unpack_from("<I", self.block_map, block * 4)[0]

    def read_mapped(self, pointer: int, within: int, size: int) -> bytes:
        if pointer >= self.allocated_count:
            raise ValueError(f"VDI map points beyond allocated blocks: {self.path}")
        self.file.seek(self.data_offset + pointer * self.block_size + within)
        data = self.file.read(size)
        if len(data) != size:
            raise ValueError(f"short VDI allocated block: {self.path}")
        return data

    def close(self) -> None:
        self.file.close()


class VdiChain:
    def __init__(self, rows: list[dict]):
        self.layers = [VdiLayer(row) for row in rows]
        if not self.layers or self.layers[0].image_type != 1 \
                or any(layer.image_type != 4 for layer in self.layers[1:]):
            raise ValueError("expected base VDI then differencing layers")
        self.logical_size = self.layers[0].logical_size
        self.block_size = self.layers[0].block_size
        if any(layer.logical_size != self.logical_size or
               layer.block_size != self.block_size for layer in self.layers):
            raise ValueError("VDI chain geometry differs between layers")

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.logical_size:
            raise ValueError("read beyond logical disk")
        result = bytearray()
        while size:
            block, within = divmod(offset, self.block_size)
            count = min(size, self.block_size - within)
            for layer in reversed(self.layers):
                pointer = layer.pointer(block)
                if pointer == 0xFFFFFFFF:
                    continue
                if pointer == 0xFFFFFFFE:
                    result.extend(bytes(count))
                else:
                    result.extend(layer.read_mapped(pointer, within, count))
                break
            else:
                result.extend(bytes(count))
            offset += count
            size -= count
        return bytes(result)

    def close(self) -> None:
        for layer in self.layers:
            layer.close()


class Ext4:
    def __init__(self, chain: VdiChain, offset: int, size: int):
        self.chain, self.offset, self.size = chain, offset, size
        sb = self.read(1024, 1024)
        if sb[56:58] != b"\x53\xef":
            raise ValueError("missing ext4 superblock")
        self.block_size = 1024 << struct.unpack_from("<I", sb, 24)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 40)[0]
        self.inode_size = struct.unpack_from("<H", sb, 88)[0]
        self.descriptor_size = struct.unpack_from("<H", sb, 254)[0] or 32
        self.feature_incompat = struct.unpack_from("<I", sb, 96)[0]
        if self.block_size not in (1024, 2048, 4096) or self.inode_size < 128 \
                or self.descriptor_size not in (32, 64) or not self.inodes_per_group:
            raise ValueError("unsupported ext4 geometry")
        self.descriptor_table = 2 * self.block_size if self.block_size == 1024 \
            else self.block_size

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.size:
            raise ValueError("read beyond root LV")
        return self.chain.read(self.offset + offset, size)

    def inode(self, number: int) -> bytes:
        group, index = divmod(number - 1, self.inodes_per_group)
        desc = self.read(self.descriptor_table + group * self.descriptor_size,
                         self.descriptor_size)
        table = struct.unpack_from("<I", desc, 8)[0]
        if self.descriptor_size >= 64:
            table |= struct.unpack_from("<I", desc, 40)[0] << 32
        return self.read(table * self.block_size + index * self.inode_size,
                         self.inode_size)

    def extents(self, node: bytes, depth_limit: int = 5) -> list[tuple[int, int, int, bool]]:
        if len(node) < 12:
            raise ValueError("short extent node")
        magic, entries, maximum, depth = struct.unpack_from("<HHHH", node)
        if magic != 0xF30A or entries > maximum or depth > depth_limit:
            raise ValueError("invalid ext4 extent header")
        found = []
        for index in range(entries):
            part = node[12 + index * 12:24 + index * 12]
            if len(part) != 12:
                raise ValueError("short ext4 extent entry")
            if depth:
                _, leaf_low, leaf_high = struct.unpack_from("<IIH", part)
                child = self.read(((leaf_high << 32) | leaf_low) * self.block_size,
                                  self.block_size)
                found.extend(self.extents(child, depth_limit - 1))
            else:
                logical, count, high, low = struct.unpack("<IHHI", part)
                uninitialized = count > 32768
                length = count - 32768 if uninitialized else count
                found.append((logical, length, (high << 32) | low, uninitialized))
        return sorted(found)

    def file_bytes(self, inode: bytes, maximum: int = 4 * 1024 * 1024) -> bytes:
        size = struct.unpack_from("<I", inode, 4)[0]
        mode = struct.unpack_from("<H", inode, 0)[0]
        if mode & 0xF000 == 0x8000:
            size |= struct.unpack_from("<I", inode, 108)[0] << 32
        if size > maximum:
            raise ValueError(f"target file exceeds {maximum} bytes")
        if not (struct.unpack_from("<I", inode, 32)[0] & 0x80000):
            raise ValueError("target inode is not extent based")
        extents = self.extents(inode[40:100])
        output = bytearray()
        for logical in range((size + self.block_size - 1) // self.block_size):
            matches = [e for e in extents if e[0] <= logical < e[0] + e[1]]
            if not matches or matches[0][3]:
                output.extend(bytes(self.block_size))
            else:
                start, _, physical, _ = matches[0]
                output.extend(self.read((physical + logical - start) * self.block_size,
                                        self.block_size))
        return bytes(output[:size])

    def lookup(self, path: str) -> bytes | None:
        node = self.inode(2)
        for component in path.strip("/").split("/"):
            if not component:
                continue
            if struct.unpack_from("<H", node, 0)[0] & 0xF000 != 0x4000:
                raise ValueError(f"path parent is not a directory: {path}")
            data = self.file_bytes(node, maximum=32 * 1024 * 1024)
            next_number = None
            for start in range(0, len(data), self.block_size):
                off, end = start, min(start + self.block_size, len(data))
                while off + 8 <= end:
                    number, length, name_length = struct.unpack_from("<IHB", data, off)
                    if length < 8 or off + length > end:
                        break
                    name = data[off + 8:off + 8 + name_length]
                    if number and name == component.encode():
                        next_number = number
                        break
                    off += length
                if next_number is not None:
                    break
            if next_number is None:
                return None
            node = self.inode(next_number)
        return node

    def extract(self, path: str) -> bytes | None:
        node = self.lookup(path)
        if node is None:
            return None
        if struct.unpack_from("<H", node, 0)[0] & 0xF000 != 0x8000:
            raise ValueError(f"target is not a regular file: {path}")
        return self.file_bytes(node)


def package_state(data: bytes) -> bool:
    text = data.decode("utf-8", "replace")
    for stanza in text.split("\n\n"):
        if re.search(r"(?m)^Package: wireguard-tools$", stanza):
            return bool(re.search(r"(?m)^Status: install ok installed$", stanza))
    return False


def inspect_run(run_id: str) -> dict:
    folder = STUDY / run_id
    chain_record = json.loads((folder / "disk-chain.json").read_text())
    verification = json.loads((folder / "verification.json").read_text())
    scenario = run_id.split("-")[1]
    if scenario not in SCENARIOS or not verification["all_checks_passed"] \
            or chain_record["snapshot_uuid"] != verification["post_snapshot_uuid"]:
        raise ValueError(f"run is not a verified lifecycle snapshot: {run_id}")
    export = json.loads((ROOT / "vm-data" / f"wg-pilot-{run_id}-post"
                         / "export-manifest.json").read_text())
    source_hashes = {item["source"]: item["source_sha256"]
                     for item in export["files"] if item.get("source_sha256")}
    chain = VdiChain(chain_record["chain_root_to_snapshot"])
    try:
        offset, size, values = geometry(chain)
        fs = Ext4(chain, offset, size)
        observations = {}
        for path in TARGETS:
            data = fs.extract(path)
            found = data is not None
            digest = hashlib.sha256(data).hexdigest() if found else None
            expected = source_hashes.get(path)
            observations[path] = {
                "present": found,
                "bytes": len(data) if found else None,
                "sha256": digest,
                "live_export_source_sha256": expected,
                "matches_live_export_source":
                    digest == expected if found and expected else
                    not found and expected is None,
            }
            if path == "/var/lib/dpkg/status" and found:
                observations[path]["wireguard_tools_installed"] = package_state(data)
        return {
            "run_id": run_id, "scenario_id": scenario,
            "snapshot_uuid": chain_record["snapshot_uuid"],
            "disk_chain_record_sha256": hashlib.sha256(
                (folder / "disk-chain.json").read_bytes()).hexdigest(),
            "chain_layers": len(chain.layers),
            "chain_size_mtime_and_uuid_match": True,
            "root_lv_offset": offset, "root_lv_size": size,
            "ext4_block_size": fs.block_size,
            "lvm_extent_count": values["extent_count"],
            "observations": observations,
        }
    finally:
        chain.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="append", help="inspect only one or more run IDs")
    parser.add_argument("--output", type=Path, help="write JSON and sibling CSV")
    args = parser.parse_args()
    with (ROOT / "results/run-register.csv").open(
        encoding="utf-8-sig", newline=""
    ) as stream:
        valid = [row["run_id"] for row in csv.DictReader(stream)
                 if row["status"] == "collected" and row["scenario_id"] in SCENARIOS]
    if len(valid) != 15:
        raise ValueError("expected 15 valid lifecycle runs")
    selected = args.run or valid
    if any(run_id not in valid for run_id in selected):
        raise ValueError("--run must name a valid lifecycle row")
    results = []
    for run_id in selected:
        result = inspect_run(run_id)
        results.append(result)
        config = result["observations"]["/etc/wireguard/wg0.conf"]
        status = result["observations"]["/var/lib/dpkg/status"]
        print(f"{run_id}: disk config={config['present']} "
              f"package={status['wireguard_tools_installed']} "
              f"export_match={all(x['matches_live_export_source'] for x in result['observations'].values())}")
    record = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "method": "read-only VDI chain overlay, GPT/LVM mapping, direct ext4 extent and directory read",
        "scope": "current allocated file instances in post-run snapshot; no journal replay or deleted-file recovery",
        "run_count": len(results), "rows": results,
        "limitations": [
            "VDI bytes were not rehashed; recorded size, mtime and UUID were checked against the prior full-chain hash records.",
            "Ext4 journal was not replayed. Absence in this current namespace does not establish absence of deleted content.",
            "This targeted reader does not validate every ext4 block or infer runtime WireGuard activity from disk files.",
        ],
    }
    if args.output:
        destination = args.output.resolve()
        if destination.exists():
            raise FileExistsError(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        csv_path = destination.with_suffix(".csv")
        with csv_path.open("x", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(("run_id", "scenario", "snapshot_uuid", "disk_config_present",
                             "disk_package_installed", "config_matches_live_export",
                             "status_matches_live_export", "all_selected_file_matches"))
            for result in results:
                obs = result["observations"]
                writer.writerow((result["run_id"], result["scenario_id"],
                    result["snapshot_uuid"], obs["/etc/wireguard/wg0.conf"]["present"],
                    obs["/var/lib/dpkg/status"]["wireguard_tools_installed"],
                    obs["/etc/wireguard/wg0.conf"]["matches_live_export_source"],
                    obs["/var/lib/dpkg/status"]["matches_live_export_source"],
                    all(x["matches_live_export_source"] for x in obs.values())))
        print(f"Disk observations: {destination}")


if __name__ == "__main__":
    main()
