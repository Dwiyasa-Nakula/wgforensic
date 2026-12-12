"""Linux post-mortem artifact collection.

Artifact families (see proposal section 2.1):

1. Installation history  - apt history.log, dpkg.log (+ rotations), dnf, pacman,
                           /var/lib/dpkg/status, /var/lib/dpkg/info/*.list
2. Configuration         - /etc/wireguard/*.conf (incl. deleted entries via TSK),
                           NetworkManager keyfiles, stray *.conf in home/tmp
3. Persistence           - wg-quick@*.service symlinks in *.wants/ directories
4. Binaries              - wg, wg-quick, wireguard-go, rosenpass
5. Logs                  - systemd journal (binary), syslog/kern.log/messages
                           (+ .gz), wg-quick "[#]" lines, kernel dynamic_debug
6. Shell history         - bash/zsh history mentioning wg/wg-quick/nmcli/rosenpass
7. PQC                   - Rosenpass configuration & key files
"""

from __future__ import annotations

import gzip
import io
import os
import re
from datetime import datetime, timezone, tzinfo

from ..evidence import EvidenceFS, FileMeta, TskFS, sha256_bytes
from ..model import (ACTIVATION, CONFIGURATION, CONFIRMED, CONTEXT, POSSIBLE, PRESENCE, PROBABLE, Case, Finding,
                     Peer)
from ..wgcrypto import redact_inline
from .journal import JournalError, JournalFile
from .logs import RELEVANT_HINT, LogRecord, ingest_records
from .wgconf import looks_like_nm_wireguard, looks_like_wg_conf, parse_nmconnection, parse_wg_conf

WG_PACKAGES = re.compile(r"\b(wireguard(?:-tools|-dkms|-go)?|rosenpass)\b")


class Ctx:
    def __init__(self, case: Case, fs: EvidenceFS, redact: bool, tz: tzinfo | None):
        self.case = case
        self.fs = fs
        self.redact = redact
        self.tz = tz
        self.intervals: list[dict] = []
        self.sha: dict[str, str] = {}

    def read(self, path: str, max_size: int = 64 * 1024 * 1024) -> bytes | None:
        try:
            data = self.fs.read_bytes(path, max_size)
        except (OSError, IOError, ValueError) as exc:
            try:
                if self.fs.stat(path) is None:
                    return None  # Most acquisition bundles contain only selected optional artifacts.
            except (OSError, IOError, ValueError):
                pass
            self.case.warn(f"could not read {path}: {exc}")
            return None
        self.sha[path] = sha256_bytes(data)
        if path.endswith(".gz"):
            try:
                data = gzip.decompress(data)
            except (OSError, EOFError):
                self.case.warn(f"could not decompress {path}")
                return None
        return data

    def local(self, naive: datetime) -> datetime:
        """Attach the evidence timezone to a naive local timestamp."""
        if self.tz is None:
            return naive
        return naive.replace(tzinfo=self.tz)


# --- timezone -----------------------------------------------------------------
def detect_timezone(fs: EvidenceFS, case: Case) -> tzinfo | None:
    from zoneinfo import ZoneInfo
    meta = fs.stat("/etc/localtime")
    name = None
    if meta and meta.is_symlink and meta.link_target and "zoneinfo/" in meta.link_target:
        name = meta.link_target.split("zoneinfo/", 1)[1]
    if fs.exists("/etc/timezone"):
        try:
            name = name or fs.read_text("/etc/timezone").strip()
        except OSError:
            pass
    # Prefer the TZif data stored in the evidence itself (works without tzdata on the host).
    for cand in ([f"/usr/share/zoneinfo/{name}"] if name else []) + ["/etc/localtime"]:
        try:
            data = fs.read_bytes(cand, 1024 * 1024)
            if data[:4] == b"TZif":
                tz = ZoneInfo.from_file(io.BytesIO(data), key=name or "evidence-localtime")
                case.add(Finding("system", f"Evidence timezone: {name or 'from /etc/localtime'}", CONTEXT, CONFIRMED,
                                 cand, "TZif parse", description="Used to interpret naive local timestamps "
                                 "(apt/dpkg logs, RFC3164 syslog)."))
                return tz
        except (OSError, IOError, ValueError):
            continue
    case.warn("Evidence timezone could not be determined; naive local timestamps are reported as-is. "
              "Use --tz to override.")
    return None


# --- 1. installation history ---------------------------------------------------------
def collect_install_history(ctx: Ctx) -> None:
    fs, case = ctx.fs, ctx.case
    for meta in fs.glob("/var/log/apt/history.log*"):
        data = ctx.read(meta.path)
        if not data:
            continue
        block: dict = {}
        start_line = 0
        for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            if line.startswith("Start-Date:"):
                block, start_line = {"start": line.split(":", 1)[1].strip()}, i
            elif ":" in line and block:
                k, v = line.split(":", 1)
                block[k.strip()] = v.strip()
            if line.startswith("End-Date:") and block:
                for action in ("Install", "Upgrade", "Remove", "Purge", "Reinstall"):
                    v = block.get(action, "")
                    pkgs = sorted(set(m.group(1) for m in WG_PACKAGES.finditer(v)))
                    if not pkgs:
                        continue
                    ts = _parse_dt(block["start"], ("%Y-%m-%d  %H:%M:%S", "%Y-%m-%d %H:%M:%S"))
                    ts = ctx.local(ts) if ts else None
                    removal = action in ("Remove", "Purge")
                    case.add(Finding(
                        "installation", f"apt {action.lower()}: {', '.join(pkgs)}", PRESENCE, CONFIRMED,
                        meta.path, "apt history.log parser", locator=f"line {start_line}", timestamp=ts,
                        timestamp_note="apt Start-Date (local time)",
                        description=f"Commandline: {block.get('Commandline', '?')}; Requested-By: "
                                    f"{block.get('Requested-By', '?')}",
                        data={"action": action, "packages": pkgs, "commandline": block.get("Commandline"),
                              "requested_by": block.get("Requested-By"), "raw": v[:400], "removal": removal},
                        source_sha256=ctx.sha.get(meta.path)), event="package_" + action.lower())
                block = {}

    dpkg_re = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (install|upgrade|remove|purge) (\S+) (\S+) (\S+)")
    for meta in fs.glob("/var/log/dpkg.log*"):
        data = ctx.read(meta.path)
        if not data:
            continue
        for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            m = dpkg_re.match(line)
            if not m or not WG_PACKAGES.search(m.group(3).split(":")[0]):
                continue
            ts = ctx.local(datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))
            case.add(Finding("installation", f"dpkg {m.group(2)} {m.group(3)} {m.group(5)}", PRESENCE, CONFIRMED,
                             meta.path, "dpkg.log parser", locator=f"line {i}", timestamp=ts,
                             timestamp_note="dpkg.log (local time)", description=line,
                             data={"action": m.group(2), "package": m.group(3), "old": m.group(4),
                                   "new": m.group(5)}, source_sha256=ctx.sha.get(meta.path)),
                     event="dpkg_" + m.group(2))

    for pattern, rx, label in (
        ("/var/log/dnf.rpm.log*", re.compile(r"^(\S+) \w+ (Installed|Erase|Upgraded?): (\S+)"), "dnf"),
        ("/var/log/pacman.log*", re.compile(r"^\[([^\]]+)\] \[ALPM\] (installed|removed|upgraded) (\S+)"), "pacman"),
    ):
        for meta in fs.glob(pattern):
            data = ctx.read(meta.path)
            if not data:
                continue
            for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
                m = rx.match(line)
                if not m or not WG_PACKAGES.search(m.group(3)):
                    continue
                ts = _parse_iso(m.group(1), ctx)
                case.add(Finding("installation", f"{label} {m.group(2).lower()} {m.group(3)}", PRESENCE, CONFIRMED,
                                 meta.path, f"{label} log parser", locator=f"line {i}", timestamp=ts,
                                 timestamp_note=f"{label} log", description=line,
                                 source_sha256=ctx.sha.get(meta.path)), event="package_" + m.group(2).lower())

    # Current package state
    status = ctx.read("/var/lib/dpkg/status")
    if status:
        for para in status.decode("utf-8", "replace").split("\n\n"):
            pm = re.search(r"^Package: (\S+)", para, re.M)
            if not pm or not WG_PACKAGES.fullmatch(pm.group(1)):
                continue
            st = re.search(r"^Status: (.+)$", para, re.M)
            ver = re.search(r"^Version: (.+)$", para, re.M)
            case.add(Finding("installation", f"dpkg status: {pm.group(1)} {ver.group(1) if ver else ''} "
                             f"({st.group(1) if st else '?'})", PRESENCE, CONFIRMED, "/var/lib/dpkg/status",
                             "dpkg status parser", description="Package state at time of acquisition.",
                             data={"package": pm.group(1), "status": st.group(1) if st else None,
                                   "version": ver.group(1) if ver else None},
                             source_sha256=ctx.sha.get("/var/lib/dpkg/status")))
    for meta in fs.glob("/var/lib/dpkg/info/*.list"):
        pkg = os.path.basename(meta.path)[:-5].split(":")[0]
        if WG_PACKAGES.fullmatch(pkg):
            case.add(Finding("installation", f"dpkg file list for {pkg} (mtime ~ install/upgrade time)", PRESENCE,
                             PROBABLE, meta.path, "file metadata", timestamp=meta.mtime,
                             timestamp_note="file mtime", data=meta.times()), event="package_files_written")


# --- 2. configuration ----------------------------------------------------------------
def register_conf(ctx: Ctx, conf, path: str, sha: str | None, deleted: bool = False, meta: FileMeta | None = None,
                  method: str = "wg-quick config parser", confidence: str = CONFIRMED) -> None:
    case = ctx.case
    name = conf.name or os.path.splitext(os.path.basename(path))[0]
    conf.name = name
    peers_txt = ", ".join(f"{(p.public_key or '?')[:10]}… → {p.endpoint or 'no endpoint'}" for p in conf.peers)
    title = f"WireGuard {conf.fmt} configuration '{name}'" + (" (DELETED entry)" if deleted else "")
    f = Finding("config", title, CONFIGURATION, confidence, path, method,
                description=f"{len(conf.peers)} peer(s): {peers_txt}. Addresses: {', '.join(conf.addresses) or '-'}"
                            + (". Full-tunnel (0.0.0.0/0 or ::/0)." if conf.full_tunnel else ""),
                timestamp=meta.mtime if meta else None, timestamp_note="file mtime" if meta else None,
                data={**conf.to_dict(), **({"file_times": meta.times()} if meta else {}), "deleted": deleted},
                source_sha256=sha)
    case.add(f, event="config_file_modified" if meta and meta.mtime else None)
    if meta and meta.crtime:
        case.timeline.append(_tl(meta.crtime, "config_file_created", f"Config '{name}' created", path, PROBABLE,
                                 f.id, "file crtime"))
    if conf.public_key:
        case.add_peer(Peer(conf.public_key, "interface", name=name, sources=[path]))
    for p in conf.peers:
        if p.public_key:
            case.add_peer(Peer(p.public_key, "peer", name=name, endpoint=p.endpoint, allowed_ips=list(p.allowed_ips),
                               has_psk=bool(p.preshared_key), sources=[path]))
    if any(p.preshared_key for p in conf.peers):
        case.add(Finding("config", f"PresharedKey present in '{name}' (possible PQC/Rosenpass or static PSK)",
                         CONFIGURATION, CONFIRMED, path, method,
                         description="A PSK alone is not post-quantum key exchange; check for Rosenpass artifacts.",
                         source_sha256=sha))
    for hook, cmds in conf.hooks.items():
        case.add(Finding("config", f"{hook} hook in '{name}'", CONTEXT, CONFIRMED, path, method,
                         description="; ".join(cmds)[:500], data={"hook": hook, "commands": cmds}, source_sha256=sha))


def collect_configs(ctx: Ctx) -> None:
    fs, case = ctx.fs, ctx.case
    seen: set[str] = set()
    include_deleted = isinstance(fs, TskFS)
    for meta in fs.glob("/etc/wireguard/*", include_deleted=include_deleted):
        if meta.is_dir:
            continue
        seen.add(meta.path)
        if meta.deleted:
            data = fs.read_deleted(meta) if isinstance(fs, TskFS) else None
            text = data.decode("utf-8", "replace") if data else ""
            if text and looks_like_wg_conf(text):
                register_conf(ctx, parse_wg_conf(text, redact=ctx.redact), meta.path, sha256_bytes(data), True, meta,
                              method="TSK deleted-entry recovery", confidence=PROBABLE)
            else:
                case.add(Finding("config", f"Deleted directory entry in /etc/wireguard: {os.path.basename(meta.path)}",
                                 CONFIGURATION, POSSIBLE, meta.path, "TSK unallocated name entry",
                                 description="File name survives in directory; content not recoverable via inode "
                                             "(see carving results).", timestamp=meta.mtime,
                                 timestamp_note="inode mtime (may be reused)", data=meta.times()),
                         event="config_deleted_entry")
            continue
        data = ctx.read(meta.path, 1024 * 1024)
        if data is None:
            continue
        text = data.decode("utf-8", "replace")
        if looks_like_wg_conf(text):
            register_conf(ctx, parse_wg_conf(text, redact=ctx.redact), meta.path, ctx.sha.get(meta.path), meta=meta)
        elif meta.path.endswith((".pub", "key", ".key")) or "key" in os.path.basename(meta.path).lower():
            case.add(Finding("config", f"Key file in /etc/wireguard: {os.path.basename(meta.path)}", CONFIGURATION,
                             PROBABLE, meta.path, "file inventory", timestamp=meta.mtime, timestamp_note="file mtime",
                             data=meta.times(), source_sha256=ctx.sha.get(meta.path)), event="key_file_modified")
    # directory itself
    d = fs.stat("/etc/wireguard")
    if d:
        case.add(Finding("config", "/etc/wireguard directory exists", PRESENCE, CONFIRMED, "/etc/wireguard",
                         "file inventory", timestamp=d.mtime, timestamp_note="directory mtime (last add/remove)",
                         data=d.times()), event="wireguard_dir_changed")

    for meta in fs.glob("/etc/NetworkManager/system-connections/*"):
        data = ctx.read(meta.path, 1024 * 1024)
        if not data:
            continue
        text = data.decode("utf-8", "replace")
        if looks_like_nm_wireguard(text):
            register_conf(ctx, parse_nmconnection(text, redact=ctx.redact), meta.path, ctx.sha.get(meta.path),
                          meta=meta, method="NetworkManager keyfile parser")

    # stray configs (downloads, home dirs, tmp)
    for top in ("/root", "/home", "/tmp", "/var/tmp", "/opt"):
        if not fs.exists(top):
            continue
        for meta in fs.walk(top, max_depth=4):
            if meta.is_dir or meta.path in seen or meta.size > 65536 or meta.size == 0:
                continue
            if not meta.path.endswith(".conf"):
                continue
            data = ctx.read(meta.path, 65536)
            if data and looks_like_wg_conf(data.decode("utf-8", "replace")):
                register_conf(ctx, parse_wg_conf(data.decode("utf-8", "replace"), redact=ctx.redact), meta.path,
                              ctx.sha.get(meta.path), meta=meta, method="filesystem scan for wg configs")


# --- 3. persistence & 4. binaries ----------------------------------------------------------
def collect_units_and_binaries(ctx: Ctx) -> None:
    fs, case = ctx.fs, ctx.case
    for meta in fs.glob("/etc/systemd/system/*.wants/wg-quick@*") + fs.glob("/etc/systemd/system/*.wants/rosenpass*"):
        unit = os.path.basename(meta.path)
        case.add(Finding("persistence", f"Unit {unit} enabled at boot ({os.path.basename(os.path.dirname(meta.path))})",
                         ACTIVATION, PROBABLE, meta.path, "systemd enablement symlink",
                         description=f"Symlink → {meta.link_target or '?'}. Created by 'systemctl enable'; "
                                     "the tunnel starts automatically at boot.",
                         timestamp=meta.mtime, timestamp_note="symlink mtime (≈ time of systemctl enable)",
                         data={"target": meta.link_target, **meta.times()}), event="unit_enabled")
    for meta in fs.glob("/etc/systemd/system/wg-quick@*") + fs.glob("/etc/systemd/system/wg-quick@*.d/*"):
        case.add(Finding("persistence", f"Custom systemd unit/override: {meta.path}", CONFIGURATION, PROBABLE,
                         meta.path, "file inventory", timestamp=meta.mtime, timestamp_note="file mtime",
                         data=meta.times()))
    for path in ("/usr/bin/wg", "/usr/bin/wg-quick", "/usr/bin/wireguard-go", "/usr/local/bin/wireguard-go",
                 "/usr/bin/rosenpass", "/usr/local/bin/rosenpass", "/usr/bin/rp", "/usr/local/bin/rp"):
        meta = fs.stat(path)
        if meta and not meta.is_dir:
            case.add(Finding("installation", f"Binary present: {path}", PRESENCE, CONFIRMED, path, "file inventory",
                             timestamp=meta.ctime or meta.mtime,
                             timestamp_note="inode ctime (≈ install)" if meta.ctime else "file mtime",
                             data=meta.times()), event="binary_installed")
    for path in ("/lib/systemd/system/wg-quick@.service", "/usr/lib/systemd/system/wg-quick@.service"):
        meta = fs.stat(path)
        if meta:
            case.add(Finding("installation", f"wg-quick systemd template present: {path}", PRESENCE, CONFIRMED, path,
                             "file inventory", data=meta.times()))
            break


# --- 5. logs ---------------------------------------------------------------------------
_SYSLOG_RFC3339 = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) (\S+) "
                             r"([^:\[\s]+)(?:\[(\d+)\])?: (.*)$")
_SYSLOG_3164 = re.compile(r"^([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) (\S+) ([^:\[\s]+)(?:\[(\d+)\])?: (.*)$")


def collect_logs(ctx: Ctx) -> None:
    fs, case = ctx.fs, ctx.case
    records: list[LogRecord] = []

    # binary journal
    journal_files = fs.glob("/var/log/journal/*/*.journal") + fs.glob("/var/log/journal/*/*.journal~") + \
        fs.glob("/run/log/journal/*/*.journal")
    jstats = {"files": 0, "entries": 0, "keyword_candidates": 0}
    for meta in journal_files:
        data = ctx.read(meta.path, 512 * 1024 * 1024)
        if not data:
            continue
        try:
            jf = JournalFile(data, meta.path)
        except JournalError as e:
            case.warn(str(e))
            continue
        jstats["files"] += 1
        oldest = newest = None
        for e in jf.entries():
            jstats["entries"] += 1
            msg = e.message
            ident = e.fields.get("SYSLOG_IDENTIFIER") or e.fields.get("_COMM")
            unit = e.fields.get("UNIT") or e.fields.get("_SYSTEMD_UNIT") or e.fields.get("USER_UNIT")
            oldest = e.realtime if oldest is None or e.realtime < oldest else oldest
            newest = e.realtime if newest is None or e.realtime > newest else newest
            if not (RELEVANT_HINT.search(msg) or (unit and "wg-quick@" in unit) or
                    (ident and ident in ("wg-quick", "wg", "wireguard-go", "rosenpass"))):
                continue
            jstats["keyword_candidates"] += 1
            iface = None
            if unit and "wg-quick@" in unit:
                iface = unit.split("@", 1)[1].rsplit(".service", 1)[0]
            records.append(LogRecord(e.realtime, msg, meta.path, f"offset 0x{e.offset:x} seq {e.seqnum}", ident, unit,
                                     "journal __REALTIME_TIMESTAMP (UTC)",
                                     extra={"iface": iface, "boot_id": e.boot_id}))
        if jf.skipped_compressed:
            case.warn(f"{meta.path}: {jf.skipped_compressed} compressed journal objects could not be decoded "
                      "(install 'zstandard' / 'lz4' Python packages).")
        if oldest:
            case.add(Finding("log", f"Journal file coverage: {os.path.basename(meta.path)}", CONTEXT, CONFIRMED,
                             meta.path, "systemd journal reader",
                             description=f"Entries from {oldest.isoformat()} to {newest.isoformat()}"
                                         + (" (file was not cleanly closed)" if jf.dirty else ""),
                             data={"oldest": oldest.isoformat(), "newest": newest.isoformat(), "dirty": jf.dirty,
                                   "compact": jf.compact}, source_sha256=ctx.sha.get(meta.path)))
    if journal_files:
        case.add(Finding("log", f"systemd journal parsed: {jstats['files']} file(s), {jstats['entries']} entries, "
                         f"{jstats['keyword_candidates']} keyword candidate(s)", CONTEXT, CONFIRMED, "/var/log/journal",
                         "systemd journal reader", data=jstats))

    # text logs
    for pattern in ("/var/log/syslog*", "/var/log/messages*", "/var/log/kern.log*", "/var/log/daemon.log*"):
        for meta in fs.glob(pattern):
            data = ctx.read(meta.path)
            if not data:
                continue
            year = (meta.mtime or datetime.now(timezone.utc)).year
            for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
                if not RELEVANT_HINT.search(line):
                    continue
                m = _SYSLOG_RFC3339.match(line)
                note = "syslog RFC3339"
                if m:
                    ts = _parse_iso(m.group(1), ctx)
                else:
                    m = _SYSLOG_3164.match(line)
                    if not m:
                        continue
                    ts = _parse_dt(f"{year} {m.group(1)}", ("%Y %b %d %H:%M:%S",))
                    ts = ctx.local(ts) if ts else None
                    note = "syslog RFC3164 (year inferred from file mtime, local time)"
                msg = m.group(5)
                if m.group(3) == "kernel":
                    msg = re.sub(r"^\[\s*\d+\.\d+\]\s*", "", msg)
                records.append(LogRecord(ts, msg, meta.path, f"line {i}", m.group(3), None, note))

    ctx.intervals += ingest_records(case, records, "log classifier (journal/syslog)", sha_by_source=ctx.sha)


# --- 6. shell history -------------------------------------------------------------------------
_HIST_CMD = re.compile(r"\b(wg-quick|wg|wireguard-go|rosenpass|rp)\b(\s+\S+)*|nmcli.*wireguard|systemctl .*wg-quick",
                       re.IGNORECASE)


def collect_shell_history(ctx: Ctx) -> None:
    fs, case = ctx.fs, ctx.case
    files = fs.glob("/root/.bash_history") + fs.glob("/root/.zsh_history") + fs.glob("/home/*/.bash_history") + \
        fs.glob("/home/*/.zsh_history") + fs.glob("/home/*/.local/share/fish/fish_history")
    for meta in files:
        data = ctx.read(meta.path, 16 * 1024 * 1024)
        if not data:
            continue
        pending_ts = None
        hits = 0
        for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            ts = None
            cmd = line
            if re.fullmatch(r"#\d{9,11}", line):           # bash HISTTIMEFORMAT marker
                pending_ts = datetime.fromtimestamp(int(line[1:]), tz=timezone.utc)
                continue
            zm = re.match(r"^: (\d{9,11}):\d+;(.*)$", line)  # zsh extended history
            if zm:
                ts, cmd = datetime.fromtimestamp(int(zm.group(1)), tz=timezone.utc), zm.group(2)
            fm = re.match(r"^- cmd: (.*)$", line)            # fish
            if fm:
                cmd = fm.group(1)
            if ts is None and pending_ts is not None:
                ts, pending_ts = pending_ts, None
            if not re.search(r"(^|[\s;|&/])(wg-quick|wg|wireguard-go|rosenpass|rp)(\s|$)|nmcli.*wireguard|"
                             r"systemctl .*wg-quick|/etc/wireguard", cmd):
                continue
            if re.search(r"(^|\s)rp(\s|$)", cmd) and "rosenpass" not in cmd and not re.search(r"rp (genkey|pubkey|exchange)", cmd):
                continue
            hits += 1
            shown = redact_inline(cmd) if ctx.redact else cmd
            case.add(Finding("shell", f"Shell command: {shown[:160]}", ACTIVATION if "up" in cmd else CONTEXT,
                             PROBABLE, meta.path, "shell history parser", locator=f"line {i}", timestamp=ts,
                             timestamp_note="history timestamp" if ts else None,
                             description="Shell history shows the command was typed; it does not prove success.",
                             data={"command": shown}, source_sha256=ctx.sha.get(meta.path)),
                     event="shell_command" if ts else None)
        if hits:
            case.add(Finding("shell", f"{hits} WireGuard-related command(s) in {meta.path}", CONTEXT, CONFIRMED,
                             meta.path, "shell history parser", timestamp=meta.mtime,
                             timestamp_note="history file mtime (≈ last shell exit)", data=meta.times()))


# --- 7. Rosenpass ------------------------------------------------------------------------------
def collect_rosenpass(ctx: Ctx) -> None:
    fs, case = ctx.fs, ctx.case
    cands = fs.glob("/etc/rosenpass/*") + fs.glob("/etc/rosenpass/*/*") + fs.glob("/root/*rosenpass*") + \
        fs.glob("/home/*/*rosenpass*") + fs.glob("/home/*/*/pqpk") + fs.glob("/root/*/pqpk")
    for meta in cands:
        if meta.is_dir:
            continue
        base = os.path.basename(meta.path)
        kind = "PQ public key (Classic McEliece)" if base == "pqpk" else \
            "PQ secret key" if base == "pqsk" else "configuration" if base.endswith(".toml") else "file"
        desc = ""
        if base.endswith(".toml"):
            data = ctx.read(meta.path, 65536)
            if data:
                txt = data.decode("utf-8", "replace")
                eps = re.findall(r'(?m)^\s*endpoint\s*=\s*"([^"]+)"', txt)
                listen = re.findall(r'(?m)^\s*listen\s*=\s*\[([^\]]*)\]', txt)
                desc = f"Endpoints: {', '.join(eps) or '-'}; listen: {', '.join(listen) or '-'}"
        case.add(Finding("pqc", f"Rosenpass {kind}: {meta.path}", CONFIGURATION, PROBABLE, meta.path,
                         "Rosenpass artifact scan", description=desc or "Post-quantum key exchange for WireGuard "
                         "(rotates the WireGuard PSK ~every 2 minutes).", timestamp=meta.mtime,
                         timestamp_note="file mtime", data=meta.times(), source_sha256=ctx.sha.get(meta.path)),
                 event="pqc_artifact")


# --- helpers ---------------------------------------------------------------------------------
def _tl(ts, event, desc, source, conf, fid, note):
    from ..model import TimelineEvent
    return TimelineEvent(ts, event, desc, source, conf, fid, note)


def _parse_dt(s: str, fmts) -> datetime | None:
    for f in fmts:
        try:
            return datetime.strptime(s.strip(), f)
        except ValueError:
            continue
    return None


def _parse_iso(s: str, ctx: Ctx) -> datetime | None:
    s = s.strip().replace("Z", "+00:00")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else ctx.local(dt)


def collect_linux(case: Case, fs: EvidenceFS, redact: bool = True, tz: tzinfo | None = None) -> Ctx:
    tz = tz or detect_timezone(fs, case)
    ctx = Ctx(case, fs, redact, tz)
    for step in (collect_install_history, collect_configs, collect_units_and_binaries, collect_logs,
                 collect_shell_history, collect_rosenpass):
        try:
            step(ctx)
        except Exception as e:  # noqa: BLE001 - one broken artifact must not abort the case
            case.warn(f"{step.__name__} failed: {type(e).__name__}: {e}")
    return ctx
