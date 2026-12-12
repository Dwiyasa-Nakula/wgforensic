"""Inventory selected Windows VPN artifacts through a recorded VDI chain."""

from __future__ import annotations

import argparse
import codecs
import hashlib
import io
import json
import struct
import sys
import zlib
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

from inspect_formal_snapshot_disk import VdiChain


ARTIFACTS = (
    r"\Program Files\WireGuard\wireguard.exe",
    r"\Program Files\WireGuard\wg.exe",
    r"\Program Files\WireGuard\Data\log.bin",
    r"\Program Files\WireGuard\Data\Configurations",
    r"\ProgramData\WG-Forensics-Pilot-01\tunnel-identity\wg-winpilot-01.conf",
    r"\Windows\System32\config\SYSTEM",
    r"\Windows\System32\winevt\Logs\System.evtx",
    r"\Windows\System32\winevt\Logs\Application.evtx",
)

OPENVPN_ARTIFACTS = (
    r"\Program Files\OpenVPN Connect\ovpnconnector.exe",
    r"\Program Files\OpenVPN Connect\OpenVPNConnect.exe",
    r"\Program Files\OpenVPN Connect\ovpnconnector.cfg",
    r"\Program Files\OpenVPN Connect\system_profiles",
    r"\ProgramData\OpenVpnForensicsPilot-01\windows-openvpn-pilot-01.ovpn",
    r"\ProgramData\OpenVpnForensicsPilot-01\ovpnconnector.log",
    r"\Windows\System32\drivers\tap_ovpnconnect.sys",
    r"\Windows\System32\config\SYSTEM",
    r"\Windows\System32\winevt\Logs\System.evtx",
    r"\Windows\System32\winevt\Logs\Application.evtx",
)

TAILSCALE_ARTIFACTS = (
    r"\Program Files\Tailscale\tailscale.exe",
    r"\Program Files\Tailscale\tailscaled.exe",
    r"\Program Files\Tailscale\tailscale-ipn.exe",
    r"\ProgramData\Tailscale\server-state.conf",
    r"\ProgramData\Tailscale\audit-log.json",
    r"\ProgramData\Tailscale\tailscaled.log.conf",
    r"\ProgramData\Tailscale\tailscaled.log1.txt",
    r"\ProgramData\Tailscale\tailscaled.log2.txt",
    r"\ProgramData\Tailscale\Logs",
    r"\Users\vboxuser\AppData\Local\Tailscale",
    r"\Windows\System32\config\SYSTEM",
    r"\Windows\System32\winevt\Logs\System.evtx",
)


class PartitionStream(io.RawIOBase):
    """Seekable read-only view of one partition in a VDI chain."""

    def __init__(self, chain: VdiChain, offset: int, size: int):
        if offset < 0 or size <= 0 or offset + size > chain.logical_size:
            raise ValueError("Partition is outside the logical disk")
        self.chain = chain
        self.offset = offset
        self.size = size
        self.position = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_CUR:
            offset += self.position
        elif whence == io.SEEK_END:
            offset += self.size
        elif whence != io.SEEK_SET:
            raise ValueError("Unsupported seek mode")
        if offset < 0:
            raise ValueError("Negative partition position")
        self.position = offset
        return offset

    def readinto(self, buffer) -> int:
        count = max(0, min(len(buffer), self.size - self.position))
        if count:
            buffer[:count] = self.chain.read(self.offset + self.position, count)
            self.position += count
        return count


def inspect_path(mft, path: str) -> dict:
    try:
        record = mft.get(path)
    except FileNotFoundError:
        return {"path": path, "status": "not found"}
    if record.is_dir():
        return {"path": path, "status": "directory present", "entries": sorted(record.listdir(ignore_dos=True))}
    if not record.is_file() or record.is_reparse_point():
        return {"path": path, "status": "present, skipped non-regular file"}
    digest = hashlib.sha256()
    with record.open() as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"path": path, "status": "file present", "bytes": record.size(), "sha256": digest.hexdigest()}


def find_bitlocker_partition(chain: VdiChain) -> dict:
    sector = 512
    header = chain.read(sector, sector)
    header_size, crc = struct.unpack_from("<II", header, 12)
    if header[:8] != b"EFI PART" or not 92 <= header_size <= sector:
        raise ValueError("Primary GPT header is missing or invalid")
    checked_header = header[:16] + bytes(4) + header[20:header_size]
    if zlib.crc32(checked_header) != crc:
        raise ValueError("Primary GPT header checksum mismatch")
    table_lba, count, size, table_crc = struct.unpack_from("<QIII", header, 72)
    table_size = count * size
    if not 128 <= size or not table_size or table_size > 4 * 1024 * 1024:
        raise ValueError("Unsupported GPT entry geometry")
    table = chain.read(table_lba * sector, table_size)
    if len(table) != table_size or zlib.crc32(table) != table_crc:
        raise ValueError("Primary GPT entry checksum mismatch")
    matches = []
    for pos in range(0, len(table), size):
        if not any(table[pos : pos + 16]):
            continue
        first, last = struct.unpack_from("<QQ", table, pos + 32)
        if first > last or (last + 1) * sector > chain.logical_size:
            raise ValueError("GPT partition exceeds the logical disk")
        boot = chain.read(first * sector, sector)
        if boot[3:11] == b"-FVE-FS-":
            matches.append({
                "offset_bytes": first * sector,
                "size_bytes": (last - first + 1) * sector,
                "boot_sector_sha256": hashlib.sha256(boot).hexdigest(),
            })
    if len(matches) != 1:
        raise ValueError(f"Expected one BitLocker partition, found {len(matches)}")
    return matches[0]


def openvpn_metadata(mft, findings: list[dict]) -> dict:
    text = {}
    for path, limit in zip((OPENVPN_ARTIFACTS[2], OPENVPN_ARTIFACTS[4], OPENVPN_ARTIFACTS[5]),
                           (16 * 1024, 32 * 1024, 1024 * 1024)):
        found = next(row for row in findings if row["path"] == path)
        if found["status"] != "file present" or found["bytes"] > limit:
            continue
        with mft.get(path).open() as stream:
            raw = stream.read(limit + 1)
        if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            text[path] = raw.decode("utf-16")
        elif b"\0" in raw[:32]:
            text[path] = raw.decode("utf-16-le")
        else:
            text[path] = raw.decode("utf-8-sig", errors="replace")
    settings = text.get(OPENVPN_ARTIFACTS[2], "")
    profile = text.get(OPENVPN_ARTIFACTS[4], "")
    log = text.get(OPENVPN_ARTIFACTS[5], "")
    safe_keys = {"dco", "is_installed", "is_running", "security_level", "vpn_protocol"}
    return {
        "connector_settings": {
            key: value for line in settings.splitlines()
            for key, _, value in [line.partition("=")] if key in safe_keys
        },
        "profile_fields": [line for line in profile.splitlines()
                           if line.startswith(("remote ", "proto ", "dev ", "cipher ", "remote-cert-tls "))],
        "inline_blocks_present": [name for name in ("ca", "cert", "key", "tls-crypt")
                                  if f"<{name}>" in profile and f"</{name}>" in profile],
        "connector_log_events": {
            "connected": log.count("EVENT: CONNECTED"),
            "disconnected": log.count("EVENT: DISCONNECTED"),
            "aes_256_gcm_data_channel": log.count("data channel: cipher AES-256-GCM"),
        },
    }


def tailscale_metadata(mft, findings: list[dict]) -> dict:
    state = findings[3]
    if state["status"] != "file present" or state["bytes"] > 4 * 1024 * 1024:
        return {"state_file_examined": False}
    with mft.get(state["path"]).open() as stream:
        raw = stream.read()
    try:
        record = json.loads(raw)
    except (UnicodeError, ValueError):
        return {"state_file_examined": True, "json_object": False}
    if not isinstance(record, dict):
        return {"state_file_examined": True, "json_object": False}
    known_names = ("_machinekey", "_profiles", "_current-profile", "_legacy-prefs")
    return {
        "state_file_examined": True,
        "json_object": True,
        "top_level_property_count": len(record),
        "known_field_names_present": [name for name in known_names if name in record],
    }


def ntfs_volume_metadata(mft) -> dict:
    from dissect.ntfs.c_ntfs import FILE_NUMBER_VOLUME

    attributes = mft.get(FILE_NUMBER_VOLUME).attributes.VOLUME_INFORMATION
    if len(attributes) != 1:
        return {"volume_information_available": False}
    with attributes[0].open() as stream:
        raw = stream.read(12)
    if len(raw) != 12:
        return {"volume_information_available": False}
    flags = int.from_bytes(raw[10:12], "little")
    return {"volume_information_available": True, "mft_record": FILE_NUMBER_VOLUME,
            "version": f"{raw[8]}.{raw[9]}", "flags": flags, "dirty_bit": bool(flags & 1)}


def tailscale_service_logs(mft, findings: list[dict]) -> list[dict]:
    directory = TAILSCALE_ARTIFACTS[8]
    folder = next(row for row in findings if row["path"] == directory)
    names = [name for name in folder.get("entries", [])
             if name.startswith("tailscale-service-") and name.endswith(".txt")]
    logs = []
    for name in names[-3:]:
        path = directory + "\\" + name
        item = inspect_path(mft, path)
        if item["status"] == "file present" and item["bytes"] <= 2 * 1024 * 1024:
            with mft.get(path).open() as stream:
                text = stream.read().decode("utf-8", errors="replace").casefold()
            item["selected_marker_counts"] = {
                marker: text.count(marker) for marker in ("magicsock", "wgengine", "switching ipn state", "derp")
            }
        logs.append(item)
    return logs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pilot", type=Path)
    parser.add_argument("--tool-dir", type=Path, help="Directory containing the Dissect Python packages")
    parser.add_argument("--product", choices=("wireguard", "openvpn", "tailscale"), default="wireguard")
    args = parser.parse_args()
    if args.tool_dir:
        sys.path.insert(0, str(args.tool_dir.resolve()))
    try:
        from dissect.fve.bde import BDE
        from dissect.ntfs import NTFS
    except ImportError as error:
        parser.exit(2, f"The offline reader needs dissect.fve and dissect.ntfs ({error}).\n")

    output = args.pilot / "offline-windows-artifacts.json"
    if output.exists():
        parser.error(f"Refusing to overwrite {output}")
    chain_bytes = (args.pilot / "disk-chain.json").read_bytes()
    chain_record = json.loads(chain_bytes.decode("utf-8-sig"))
    chain_sha256 = hashlib.sha256(chain_bytes).hexdigest()
    paths = {"wireguard": ARTIFACTS, "openvpn": OPENVPN_ARTIFACTS, "tailscale": TAILSCALE_ARTIFACTS}[args.product]

    rows = chain_record["chain_root_to_snapshot"]
    chain = VdiChain(rows)
    try:
        if args.product == "wireguard":
            inventory = json.loads((args.pilot / "offline-partition-inventory.json").read_text(encoding="utf-8-sig"))
            if inventory["disk_chain_manifest_sha256"] != chain_sha256:
                raise ValueError("Partition inventory does not match the VDI chain manifest")
            partition, = [p for p in inventory["partitions"] if p["observed_signature"] == "BitLocker (FVE)"]
        else:
            partition = find_bitlocker_partition(chain)
        with PartitionStream(chain, partition["offset_bytes"], partition["size_bytes"]) as volume:
            if hashlib.sha256(volume.read(512)).hexdigest() != partition["boot_sector_sha256"]:
                raise ValueError("Partition boot sector does not match inventory")
            volume.seek(0)
            bitlocker = BDE(volume)
            if not bitlocker.has_clear_key():
                raise ValueError("The reader found no clear protector in valid BitLocker metadata")
            bitlocker.unlock_with_clear_key()
            with bitlocker.open() as plaintext:
                ntfs = NTFS(plaintext)
                if ntfs.mft is None:
                    raise ValueError("NTFS master file table is unavailable")
                findings = [inspect_path(ntfs.mft, path) for path in paths]
                if args.product == "openvpn":
                    selected_metadata = openvpn_metadata(ntfs.mft, findings)
                elif args.product == "tailscale":
                    selected_metadata = tailscale_metadata(ntfs.mft, findings)
                    selected_metadata["ntfs_volume"] = ntfs_volume_metadata(ntfs.mft)
                    findings.extend(tailscale_service_logs(ntfs.mft, findings))
        for row in rows:
            stat = Path(row["path"]).stat()
            if stat.st_size != row["bytes"] or stat.st_mtime_ns != row["mtime_ns"]:
                raise ValueError("Source VDI changed during the read")
    finally:
        chain.close()

    installer = json.loads((args.pilot / "installer.json").read_text(encoding="utf-8-sig"))
    record_key = {"wireguard": "binary_sha256", "openvpn": "connector_sha256", "tailscale": "cli_sha256"}[args.product]
    installed_hash = installer[record_key].lower()
    result = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "snapshot_uuid": chain_record["snapshot_uuid"],
        "disk_chain_manifest_sha256": chain_sha256,
        "method": "Read-only VDI overlay, BitLocker clear protector, and allocated NTFS paths",
        "parser_versions": {name: version(name) for name in ("dissect.fve", "dissect.ntfs")},
        "artifacts": findings,
        "comparison": {
            f"{args.product}_executable_install_sha256": installed_hash,
            f"{args.product}_executable_matches_install": findings[0].get("sha256") == installed_hash,
        },
    }
    if args.product in ("openvpn", "tailscale"):
        result["acquisition_type"] = chain_record.get("acquisition_type", "named_snapshot")
        result["partition"] = partition
        result["selected_metadata"] = selected_metadata
    if args.product == "openvpn":
        profile_hash = json.loads((args.pilot / "service-config.json").read_text(encoding="utf-8-sig"))["profile_sha256"].lower()
        result["comparison"]["openvpn_profile_matches_live_hash"] = findings[4].get("sha256") == profile_hash
    if args.product == "tailscale":
        live_inventory = args.pilot / "stopped-live/native-files.json"
        if live_inventory.is_file():
            live_rows = json.loads(live_inventory.read_text(encoding="utf-8-sig"))
            matched = next((row for row in live_rows if row["path"].casefold() ==
                            ("c:" + TAILSCALE_ARTIFACTS[3]).casefold()), None)
            if matched and matched.get("sha256"):
                result["comparison"]["tailscale_state_matches_stopped_live_hash"] = (
                    findings[3].get("sha256") == matched["sha256"]
                )
    with output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(f"Recorded {len(findings)} offline artifact observations in {output}")


if __name__ == "__main__":
    main()
