#!/usr/bin/env python3
"""Export a redacted, read-only Ubuntu pilot bundle for wgforensic.

This is a transformed triage export, not a forensic disk image. It cannot be
used to measure deleted-file recovery or artifact persistence.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path

MAX_FILE = 64 * 1024 * 1024
RELEVANT = re.compile(r"wireguard|wg-quick|handshake|rosenpass|\[#\]", re.I)
ASSIGNMENT = re.compile(r"^(\s*)([A-Za-z][A-Za-z-]*)(\s*=\s*)(.*)$")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def public_from_wg(private: str) -> str | None:
    try:
        result = subprocess.run(["wg", "pubkey"], input=private.strip() + "\n", text=True,
                                capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    value = result.stdout.strip()
    return value if result.returncode == 0 and len(value) == 44 else None


def sanitize_config(text: str) -> tuple[str, list[str]]:
    section = ""
    out: list[str] = []
    changes: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].lower()
            out.append(line)
            continue
        match = ASSIGNMENT.match(line)
        if not match:
            out.append(line)
            continue
        pad, key, separator, value = match.groups()
        lower = key.lower()
        if lower in ("privatekey", "private-key"):
            private = value.split("#", 1)[0].strip()
            public = public_from_wg(private) if section in ("interface", "wireguard") else None
            if public:
                name = "PublicKey" if section == "interface" else "public-key"
                out.append(f"{pad}{name}{separator}{public}")
                changes.append("replaced interface private key with derived public key")
            else:
                out.append(f"{pad}# {key} removed; public key unavailable")
                changes.append("removed private key; public key unavailable")
        elif lower in ("presharedkey", "preshared-key"):
            out.append(f"{pad}{key}{separator}<REDACTED>")
            changes.append("redacted preshared key")
        elif lower in ("preup", "postup", "predown", "postdown"):
            out.append(f"{pad}{key}{separator}<REDACTED>")
            changes.append("redacted hook command")
        else:
            out.append(line)
    return "\n".join(out) + "\n", sorted(set(changes))


def export_file(source: Path, root: Path, output: Path, manifest: list[dict],
                changes: list[str] | None = None, content: str | None = None) -> None:
    if source.is_symlink() or not source.is_file():
        return
    size = source.stat().st_size
    if size > MAX_FILE:
        manifest.append({"source": str(source), "status": "skipped_oversize", "size": size})
        return
    relative = source.relative_to(root)
    target = output / "evidence" / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if content is None:
        shutil.copy2(source, target)
    else:
        target.write_text(content, encoding="utf-8")
        shutil.copystat(source, target)
    manifest.append({"source": str(source), "export_path": str(target.relative_to(output)),
                     "source_size": size, "source_sha256": sha256(source),
                     "export_sha256": sha256(target), "transforms": changes or []})


def export_journal(output: Path, manifest: list[dict], days: int) -> None:
    try:
        proc = subprocess.Popen(["journalctl", "--no-pager", "-o", "json", "--since", f"{days} days ago"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except OSError as exc:
        manifest.append({"source": "journalctl", "status": f"unavailable: {exc}"})
        return
    target = output / "evidence" / "var" / "log" / "syslog"
    target.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    hostname = socket.gethostname()
    with target.open("w", encoding="utf-8") as fh:
        assert proc.stdout is not None
        for raw in proc.stdout:
            if len(raw) > 4 * 1024 * 1024:
                continue
            try:
                entry = json.loads(raw)
            except json.JSONDecodeError:
                continue
            message = str(entry.get("MESSAGE", "")).replace("\n", " ")
            unit = str(entry.get("_SYSTEMD_UNIT", ""))
            if not (RELEVANT.search(message) or "wg-quick@" in unit):
                continue
            # Only emit direct WireGuard diagnostics and known wg-quick markers.
            if "[#]" in message and not re.search(
                r"\[#\] (?:ip link|ip -[46] address|wg setconf|resolvconf|wireguard-go)", message):
                continue
            message = re.sub(r"(?i)(\b(?:PrivateKey|PresharedKey|private-key|preshared-key)\b\s*[=:]\s*)\S+",
                             r"\1<REDACTED>", message)
            try:
                stamp = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000,
                                              tz=timezone.utc).isoformat()
            except (KeyError, ValueError, OverflowError, OSError):
                continue
            ident = str(entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or "systemd")
            ident = re.sub(r"[^A-Za-z0-9_.@-]", "_", ident)
            fh.write(f"{stamp} {hostname} {ident}: {message}\n")
            count += 1
            if count >= 10000:
                break
    proc.terminate()
    proc.wait(timeout=5)
    manifest.append({"source": "journalctl", "export_path": str(target.relative_to(output)),
                     "export_sha256": sha256(target), "transforms": ["WireGuard-related records only", "secret redaction"],
                     "record_count": count, "days": days})


def runtime_inventory() -> dict:
    """Read public WireGuard identifiers without collecting private or PSK data."""
    probes = {
        "kernel": ["uname", "-r"],
        "wireguard_version": ["wg", "--version"],
        "interfaces": ["wg", "show", "interfaces"],
        "interface_public_keys": ["wg", "show", "all", "public-key"],
        "latest_handshakes": ["wg", "show", "all", "latest-handshakes"],
    }
    data: dict[str, dict] = {}
    for name, command in probes.items():
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
            data[name] = {"exit_code": result.returncode, "stdout": result.stdout.strip(),
                          "stderr": result.stderr.strip()}
        except (OSError, subprocess.TimeoutExpired) as exc:
            data[name] = {"error": str(exc)}
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", help="New output folder for the pilot export")
    parser.add_argument("--source", default="/", help="Source filesystem root, for offline checks (default: /)")
    parser.add_argument("--days", type=int, default=7, help="Journal lookback for a live VM")
    args = parser.parse_args()
    source = Path(args.source).resolve()
    output = Path(args.output).resolve()
    if not source.is_dir() or args.days < 1:
        parser.error("source must be a directory and --days must be positive")
    if output.exists():
        parser.error("output already exists; use a new path for every run")
    output.mkdir(parents=True)
    try:
        os.chmod(output, 0o700)
    except OSError:
        pass  # Some VM shared folders do not implement POSIX permission bits.
    manifest: list[dict] = []
    for pattern in ("var/log/apt/history.log*", "var/log/dpkg.log*", "var/lib/dpkg/status",
                    "etc/timezone"):
        for item in glob.glob(str(source / pattern)):
            export_file(Path(item), source, output, manifest)
    timezone_file = source / "etc" / "timezone"
    if timezone_file.is_file():
        zone_name = timezone_file.read_text(encoding="utf-8", errors="replace").strip()
        if (re.fullmatch(r"[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*", zone_name)
                and all(part not in (".", "..") for part in zone_name.split("/"))):
            export_file(source / "usr" / "share" / "zoneinfo" / zone_name, source, output, manifest)
    for pattern in ("etc/wireguard/*.conf", "etc/NetworkManager/system-connections/*.nmconnection"):
        for item in glob.glob(str(source / pattern)):
            path = Path(item)
            if path.is_symlink() or path.stat().st_size > MAX_FILE:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if path.suffix == ".nmconnection" and not re.search(r"(?im)^\s*type\s*=\s*wireguard\s*$", text):
                continue
            sanitized, changes = sanitize_config(text)
            export_file(path, source, output, manifest, changes, sanitized)
    if source == Path("/"):
        export_journal(output, manifest, args.days)
    metadata = {"created_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source), "output": str(output),
                "purpose": "redacted pilot triage, not a forensic disk image",
                "host": socket.gethostname(), "files": manifest}
    if source == Path("/"):
        metadata["runtime_inventory"] = runtime_inventory()
    (output / "export-manifest.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    if os.environ.get("SUDO_UID") and hasattr(os, "chown"):
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", "0"))
        for current, directories, files in os.walk(output):
            for path in [current] + [os.path.join(current, name) for name in directories + files]:
                try:
                    os.chown(path, uid, gid)
                except OSError:
                    pass
    print(f"Exported {len(manifest)} source(s) to {output}; inspect the manifest before sharing.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
