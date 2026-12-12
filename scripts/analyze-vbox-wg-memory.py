#!/usr/bin/env python3
"""Read-only WireGuard static-key recovery from a VirtualBox ELF VM core.

The scan is targeted to known public keys. It uses the upstream Linux
noise_static_identity layout (32-byte static_public followed by 32-byte
static_private), then independently derives the public key from each adjacent
candidate. Default output contains no private-key bytes.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "wgforensic"))
from wgforensic.wgcrypto import _x25519, decode_key  # noqa: E402

CHUNK = 8 * 1024 * 1024
PUBLIC_BYTES = 32
ELF_HEADER_BYTES = 64
PROGRAM_HEADER_BYTES = 56
X25519_BASE = (9).to_bytes(32, "little")


@dataclass(frozen=True)
class LoadRange:
    file_start: int
    file_end: int
    guest_physical_start: int

    def contains(self, offset: int, length: int) -> bool:
        return self.file_start <= offset and offset + length <= self.file_end

    def guest_address(self, offset: int) -> int:
        return self.guest_physical_start + offset - self.file_start


def load_ranges(core: Path) -> list[LoadRange]:
    size = core.stat().st_size
    with core.open("rb") as source:
        header = source.read(ELF_HEADER_BYTES)
        if (len(header) != ELF_HEADER_BYTES or header[:4] != b"\x7fELF"
                or header[4:6] != b"\x02\x01"):
            raise ValueError("expected a little-endian ELF64 VM core")
        elf_type = struct.unpack_from("<H", header, 16)[0]
        if elf_type != 4:
            raise ValueError("expected ELF core type ET_CORE")
        phoff = struct.unpack_from("<Q", header, 32)[0]
        entry_size, count = struct.unpack_from("<HH", header, 54)
        if (entry_size < PROGRAM_HEADER_BYTES or count < 1 or count > 4096
                or phoff + entry_size * count > size):
            raise ValueError("invalid ELF program-header table")
        source.seek(phoff)
        ranges = []
        for _ in range(count):
            record = source.read(entry_size)
            kind, _flags, offset, _vaddr, paddr, filesz, memsz, _align = struct.unpack_from(
                "<IIQQQQQQ", record
            )
            if kind != 1 or not filesz:
                continue
            if filesz > memsz or offset + filesz > size:
                raise ValueError("invalid PT_LOAD extent")
            ranges.append(LoadRange(offset, offset + filesz, paddr))
    if not ranges:
        raise ValueError("no file-backed PT_LOAD guest-memory segments")
    return ranges


def known_public_keys(ground_truth: Path) -> dict[str, bytes]:
    data = json.loads(ground_truth.read_text(encoding="utf-8-sig"))
    keys = {}
    for role in ("client", "server"):
        text = str(data.get(f"{role}_public_key") or "")
        raw = decode_key(text)
        if raw is None:
            raise ValueError(f"missing or invalid {role} public key in ground truth")
        keys[role] = raw
    if len(set(keys.values())) != len(keys):
        raise ValueError("client and server public keys are identical")
    return keys


def scan_core(core: Path, targets: dict[str, bytes]) -> tuple[str, dict[str, set[int]]]:
    """Hash the entire file while locating known raw 32-byte public keys."""
    digest = hashlib.sha256()
    hits = {role: set() for role in targets}
    tail = b""
    completed = 0
    with core.open("rb") as source:
        while block := source.read(CHUNK):
            digest.update(block)
            data = tail + block
            base = completed - len(tail)
            for role, needle in targets.items():
                at = data.find(needle)
                while at >= 0:
                    hits[role].add(base + at)
                    at = data.find(needle, at + 1)
            completed += len(block)
            tail = data[-(PUBLIC_BYTES - 1):]
    return digest.hexdigest(), hits


def _clamped(private: bytes) -> bool:
    return (len(private) == 32 and private[0] & 7 == 0
            and private[31] & 0x80 == 0 and private[31] & 0x40 != 0)


def validated_keys(core: Path, ranges: list[LoadRange],
                   public: dict[str, bytes],
                   hits: dict[str, set[int]]) -> tuple[dict[str, list[dict]], dict[str, bytes]]:
    observations: dict[str, list[dict]] = {role: [] for role in public}
    secrets: dict[str, bytes] = {}
    with core.open("rb") as source:
        for role, offsets in hits.items():
            for public_offset in sorted(offsets):
                private_offset = public_offset + PUBLIC_BYTES
                segment = next((span for span in ranges
                                if span.contains(public_offset, 2 * PUBLIC_BYTES)), None)
                if segment is None:
                    continue
                source.seek(private_offset)
                candidate = source.read(PUBLIC_BYTES)
                if not _clamped(candidate):
                    continue
                if _x25519(candidate, X25519_BASE) != public[role]:
                    continue
                if role in secrets and secrets[role] != candidate:
                    raise ValueError(f"multiple distinct validated private keys for {role}")
                secrets[role] = candidate
                observations[role].append({
                    "public_key_file_offset": public_offset,
                    "private_key_file_offset": private_offset,
                    "private_key_guest_physical_address": f"0x{segment.guest_address(private_offset):x}",
                    "same_pt_load_segment": True,
                    "private_key_clamped": True,
                    "derived_public_matches_expected": True,
                })
    return observations, secrets


def live_key_check(live_root: Path | None, public: dict[str, bytes]) -> dict[str, bool] | None:
    if live_root is None:
        return None
    matches = {}
    for role, marker in (("client", "c"), ("server", "s")):
        paths = list(live_root.glob(f"netns-*-{marker}-*/wg-public-key.txt"))
        if len(paths) != 1:
            raise ValueError(f"expected one {role} namespace public-key file under {live_root}")
        path = paths[0]
        fields = path.read_text(encoding="utf-8").strip().split()
        matches[role] = any(decode_key(field) == public[role] for field in fields)
    return matches


def secure_export_dir(path: Path, grant_principal: str | None) -> None:
    if path.exists():
        raise ValueError(f"secret directory already exists: {path}")
    if os.name == "nt" and not grant_principal:
        raise ValueError("--grant-principal is required for a Windows secret export")
    path.mkdir(parents=True, exist_ok=False, mode=0o700)
    if os.name != "nt":
        path.chmod(0o700)
        return
    current = subprocess.run(["whoami"], capture_output=True, text=True, check=True).stdout.strip()
    if not current:
        raise ValueError("could not identify current Windows principal")
    subprocess.run(["icacls", str(path), "/inheritance:r"],
                   capture_output=True, text=True, check=True)
    grants = [f"{current}:(OI)(CI)F",
              f"{grant_principal}:(OI)(CI)F",
              "NT AUTHORITY\\SYSTEM:(OI)(CI)F"]
    result = subprocess.run(["icacls", str(path), "/grant:r", *grants],
                            capture_output=True, text=True, check=True)
    if "Failed processing 0 files" not in result.stdout:
        raise ValueError("Windows ACL grant did not confirm success")


def export_secrets(path: Path, grant_principal: str | None,
                   public: dict[str, bytes], secrets: dict[str, bytes]) -> Path:
    secure_export_dir(path, grant_principal)
    target = path / "wireguard-static-private-keys.json"
    payload = {
        "key_type": "effective_clamped_wireguard_static_private_scalar",
        "note": "Lab evidence only. These are static private scalars, not session keys or Rosenpass PSKs.",
        "keys": [{
            "role": role,
            "public_key_base64": base64.b64encode(public[role]).decode("ascii"),
            "private_key_base64": base64.b64encode(secret).decode("ascii")
        } for role, secret in sorted(secrets.items())]
    }
    with target.open("x", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    if os.name != "nt":
        target.chmod(0o600)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--ground-truth", required=True, type=Path)
    parser.add_argument("--live-root", type=Path)
    parser.add_argument("--output", required=True, type=Path, help="redacted JSON result")
    parser.add_argument("--secret-dir", type=Path,
                        help="new restricted directory for a local private-key export")
    parser.add_argument("--grant-principal",
                        help="Windows user to grant access to --secret-dir")
    args = parser.parse_args(argv)
    if args.output.resolve() == args.core.resolve():
        raise ValueError("result path must differ from core")
    manifest = json.loads(args.manifest.read_text(encoding="utf-8-sig"))
    expected_size = int(manifest["core_size_bytes"])
    expected_sha = str(manifest["core_sha256"]).lower()
    actual_size = args.core.stat().st_size
    if actual_size != expected_size:
        raise ValueError("core size does not match acquisition manifest")
    ranges = load_ranges(args.core)
    public = known_public_keys(args.ground_truth)
    live_matches = live_key_check(args.live_root, public)
    actual_sha, hits = scan_core(args.core, public)
    if actual_sha != expected_sha:
        raise ValueError("core SHA-256 does not match acquisition manifest")
    observations, secrets = validated_keys(args.core, ranges, public, hits)
    output = {
        "analysis_type": "targeted_virtualbox_wireguard_static_key_scan",
        "analyzed_utc": datetime.now(timezone.utc).isoformat(),
        "core": str(args.core.resolve()),
        "core_size_bytes": actual_size,
        "core_sha256": actual_sha,
        "manifest_sha256_match": True,
        "method": "Search known raw public keys in ELF64 PT_LOAD guest RAM; inspect the immediately following 32 bytes as Linux noise_static_identity.static_private; require clamped scalar and X25519 public-key derivation match.",
        "public_key_source": str(args.ground_truth.resolve()),
        "live_public_key_matches": live_matches,
        "pt_load_segments": len(ranges),
        "roles": {
            role: {
                "expected_public_key_base64": base64.b64encode(public[role]).decode("ascii"),
                "raw_public_key_hits": len(hits[role]),
                "validated_static_private_key_copies": len(observations[role]),
                "unique_effective_static_private_key_found": role in secrets,
                "locations": observations[role],
            } for role in public
        },
        "static_private_keys_found": len(secrets),
        "secret_export": None,
        "limits": [
            "A validated adjacent scalar is the effective clamped kernel static private key. It may differ in clamp bits from an original user-supplied config value.",
            "This targeted scan does not recover WireGuard session keys, Rosenpass PSKs or plaintext, and a miss would not prove their absence.",
            "The ground-truth and live identifiers came from the controlled guest pilot; host/guest clock offset was not independently measured."
        ]
    }
    if args.secret_dir and secrets:
        exported = export_secrets(args.secret_dir, args.grant_principal, public, secrets)
        output["secret_export"] = str(exported.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"Validated static private keys: {len(secrets)}/{len(public)} roles")
    print(f"Redacted analysis: {args.output.resolve()}")
    if output["secret_export"]:
        print(f"Restricted local key file: {output['secret_export']}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"memory scan: {error}", file=sys.stderr)
        raise SystemExit(2)
