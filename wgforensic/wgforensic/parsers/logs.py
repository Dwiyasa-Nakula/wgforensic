"""Shared log semantics.

Log lines from very different sources (systemd journal, text syslog, kernel
dmesg with WireGuard ``dynamic_debug``, wireguard-windows ``log.bin``,
Rosenpass) are normalised into :class:`LogRecord` objects and classified by a
single rule table, so the same interpretation is applied everywhere.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..model import (ACTIVATION, ACTIVITY, CONFIGURATION, CONFIRMED, CONTEXT, HANDSHAKE, POSSIBLE, PRESENCE, PROBABLE,
                     Case, Finding, TimelineEvent)
from ..wgcrypto import redact_inline


@dataclass
class LogRecord:
    timestamp: datetime | None
    message: str
    source: str                   # file path
    locator: str | None = None    # line number / journal offset / ring index
    identifier: str | None = None  # SYSLOG_IDENTIFIER / process name / tag
    unit: str | None = None
    timestamp_note: str = "log record"
    extra: dict = field(default_factory=dict)


@dataclass
class Rule:
    event: str
    pattern: re.Pattern
    level: str
    confidence: str
    title: str
    aggregate: bool = False       # high-frequency events are summarised in one finding


def _r(p: str) -> re.Pattern:
    return re.compile(p)


RULES: list[Rule] = [
    # --- wg-quick (Linux) ------------------------------------------------
    Rule("tunnel_up", _r(r"\[#\] ip link add (?:dev )?(?P<iface>\S+) type wireguard"), ACTIVATION, CONFIRMED,
         "wg-quick created WireGuard interface {iface}"),
    Rule("tunnel_up", _r(r"\[#\] wireguard-go (?P<iface>\S+)"), ACTIVATION, CONFIRMED,
         "wg-quick started userspace wireguard-go for {iface}"),
    Rule("config_applied", _r(r"\[#\] wg setconf (?P<iface>\S+)"), ACTIVATION, CONFIRMED,
         "wg-quick applied peer configuration to {iface}"),
    Rule("address_assigned", _r(r"\[#\] ip -[46] address add (?P<addr>\S+) dev (?P<iface>\S+)"), CONTEXT, CONFIRMED,
         "Tunnel address {addr} assigned to {iface}"),
    Rule("dns_set", _r(r"\[#\] resolvconf -a (?:tun\.)?(?P<iface>\S+)"), CONTEXT, CONFIRMED,
         "Tunnel DNS configured via resolvconf for {iface}"),
    Rule("full_tunnel", _r(r"\[#\] wg set (?P<iface>\S+) fwmark (?P<mark>\d+)"), CONFIGURATION, CONFIRMED,
         "Full-tunnel policy routing (fwmark {mark}) enabled on {iface}"),
    Rule("tunnel_down", _r(r"\[#\] ip link delete dev (?P<iface>\S+)"), ACTIVATION, CONFIRMED,
         "wg-quick deleted WireGuard interface {iface}"),
    Rule("wgquick_error", _r(r"wg-quick: (?P<err>.+)"), CONTEXT, PROBABLE, "wg-quick error: {err}"),
    # --- systemd unit lifecycle -----------------------------------------
    Rule("unit_start", _r(r"^(?:Starting|Started|Finished) (?P<unit>wg-quick@[^ ]+?\.service)"), ACTIVATION, PROBABLE,
         "systemd started {unit}"),
    Rule("unit_stop", _r(r"^(?:Stopping|Stopped) (?P<unit>wg-quick@[^ ]+?\.service)"), ACTIVATION, PROBABLE,
         "systemd stopped {unit}"),
    Rule("unit_stop", _r(r"^(?P<unit>wg-quick@[^ :]+?\.service): Deactivated successfully"), ACTIVATION, PROBABLE,
         "systemd deactivated {unit}"),
    Rule("unit_failed", _r(r"^Failed to start (?P<unit>wg-quick@[^ ]+?\.service)"), CONTEXT, CONFIRMED,
         "systemd failed to start {unit}"),
    # --- WireGuard kernel / WireGuardNT / wireguard-go messages ------------
    Rule("handshake_init_sent", _r(r"(?:(?P<iface>[\w.-]+): )?Sending handshake initiation to peer (?P<peer>\d+) \((?P<ep>[^)]+)\)"),
         HANDSHAKE, PROBABLE, "Handshake initiation sent to peer {peer} at {ep}", aggregate=True),
    Rule("handshake_completed", _r(r"(?:(?P<iface>[\w.-]+): )?Receiving handshake response from peer (?P<peer>\d+) \((?P<ep>[^)]+)\)"),
         HANDSHAKE, CONFIRMED, "Handshake response received from peer {peer} at {ep}", aggregate=True),
    Rule("handshake_init_received", _r(r"(?:(?P<iface>[\w.-]+): )?Receiving handshake initiation from peer (?P<peer>\d+) \((?P<ep>[^)]+)\)"),
         HANDSHAKE, CONFIRMED, "Handshake initiation received from peer {peer} at {ep}", aggregate=True),
    Rule("handshake_response_sent", _r(r"(?:(?P<iface>[\w.-]+): )?Sending handshake response to peer (?P<peer>\d+) \((?P<ep>[^)]+)\)"),
         HANDSHAKE, CONFIRMED, "Handshake response sent to peer {peer} at {ep}", aggregate=True),
    Rule("keypair_created", _r(r"(?:(?P<iface>[\w.-]+): )?Keypair (?P<kp>\d+) created for peer (?P<peer>\d+)"),
         HANDSHAKE, CONFIRMED, "Session keypair {kp} created for peer {peer}", aggregate=True),
    Rule("handshake_retry", _r(r"(?:(?P<iface>[\w.-]+): )?Handshake for peer (?P<peer>\d+) \((?P<ep>[^)]+)\) did not complete"),
         HANDSHAKE, CONFIRMED, "Handshake with peer {peer} at {ep} did not complete (retrying)", aggregate=True),
    Rule("keepalive", _r(r"(?:(?P<iface>[\w.-]+): )?(?:Receiving|Sending) keepalive packet (?:from|to) peer (?P<peer>\d+) \((?P<ep>[^)]+)\)"),
         ACTIVITY, CONFIRMED, "Keepalive exchanged with peer {peer} at {ep}", aggregate=True),
    Rule("invalid_handshake", _r(r"(?:(?P<iface>[\w.-]+): )?Invalid (?:handshake initiation|MAC of handshake)[^\n]*?from (?P<ep>\S+)"),
         CONTEXT, CONFIRMED, "Invalid handshake received from {ep}", aggregate=True),
    Rule("peer_created", _r(r"(?:(?P<iface>[\w.-]+): )?Peer (?P<peer>\d+) created"), CONFIGURATION, CONFIRMED,
         "Peer {peer} created on interface", aggregate=True),
    Rule("wg_interface_created", _r(r"(?:(?P<iface>[\w.-]+): )?Interface (?:created|up)$"), ACTIVATION, CONFIRMED,
         "WireGuard interface created / up"),
    Rule("wg_interface_destroyed", _r(r"(?:(?P<iface>[\w.-]+): )?Interface (?:destroyed|down)$"), ACTIVATION, CONFIRMED,
         "WireGuard interface destroyed / down"),
    Rule("module_loaded", _r(r"WireGuard (?P<ver>\S+) loaded"), PRESENCE, CONFIRMED,
         "WireGuard kernel module {ver} loaded"),
    # --- wireguard-windows (log.bin) -------------------------------------
    Rule("tunnel_up", _r(r"Startup complete"), ACTIVATION, CONFIRMED, "Tunnel startup complete"),
    Rule("tunnel_down", _r(r"Shutting down"), ACTIVATION, CONFIRMED, "Tunnel shutting down"),
    Rule("service_start", _r(r"Starting WireGuard/(?P<ver>\S+)"), PRESENCE, CONFIRMED,
         "WireGuard {ver} service starting"),
    Rule("dns_resolve", _r(r"Resolving DNS names"), CONTEXT, PROBABLE, "Resolving peer endpoint DNS names"),
    # --- Rosenpass (PQC) ---------------------------------------------------
    Rule("pqc_key_exchanged", _r(r"output-key peer (?P<peer>\S+) key-file \"?(?P<file>[^\" ]+)\"? exchanged"),
         HANDSHAKE, CONFIRMED, "Rosenpass post-quantum key exchanged with peer {peer}", aggregate=True),
    Rule("pqc_key_stale", _r(r"output-key peer (?P<peer>\S+) key-file \"?(?P<file>[^\" ]+)\"? stale"),
         HANDSHAKE, CONFIRMED, "Rosenpass key for peer {peer} became stale", aggregate=True),
]

UP_EVENTS = {"tunnel_up", "unit_start", "wg_interface_created"}
DOWN_EVENTS = {"tunnel_down", "unit_stop", "wg_interface_destroyed"}

RELEVANT_HINT = re.compile(r"wireguard|wg-quick|\[#\]|handshake|keypair|keepalive|rosenpass|output-key|"
                           r"Startup complete|Shutting down|Interface (?:created|destroyed)|Peer \d+ created",
                           re.IGNORECASE)


def classify(message: str) -> tuple[Rule, dict] | None:
    for rule in RULES:
        m = rule.pattern.search(message)
        if m:
            groups = {k: v for k, v in m.groupdict().items() if v is not None}
            return rule, groups
    return None


def _fmt(template: str, groups: dict) -> str:
    class D(dict):
        def __missing__(self, k):
            return "?"
    return template.format_map(D(groups))


def ingest_records(case: Case, records: list[LogRecord], method: str, default_iface: str | None = None,
                   sha_by_source: dict[str, str] | None = None) -> list[dict]:
    """Classify log records, add findings/timeline events, and return tunnel up/down intervals."""
    sha_by_source = sha_by_source or {}
    aggregates: dict[tuple, dict] = {}
    marks: list[tuple[datetime, str, str, str]] = []   # (ts, iface, up|down, source)
    for rec in records:
        safe_message = redact_inline(rec.message)
        hit = classify(safe_message)
        if hit is None:
            continue
        rule, groups = hit
        if rule.title in ("Tunnel startup complete", "Tunnel shutting down"):
            origin = " ".join(filter(None, (rec.identifier, rec.unit, rec.source)))
            if not re.search(r"wireguard|wg-quick|log\.bin", origin, re.IGNORECASE):
                continue
        iface = groups.get("iface") or rec.extra.get("iface") or default_iface
        if rule.event in ("unit_start", "unit_stop", "unit_failed") and "unit" in groups:
            iface = groups["unit"].split("@", 1)[1].rsplit(".service", 1)[0]
        if iface:
            groups.setdefault("iface", iface)
        title = _fmt(rule.title, groups)
        if iface and "{iface}" not in rule.title:
            title = f"[{iface}] {title}"
        if rule.aggregate:
            key = (rule.event, iface, groups.get("peer"), groups.get("ep"), rec.source)
            agg = aggregates.setdefault(key, {"rule": rule, "groups": groups, "title": title, "count": 0,
                                              "first": None, "last": None, "first_loc": rec.locator,
                                              "source": rec.source})
            agg["count"] += 1
            if rec.timestamp:
                if agg["first"] is None or rec.timestamp < agg["first"]:
                    agg["first"], agg["first_loc"] = rec.timestamp, rec.locator
                if agg["last"] is None or rec.timestamp > agg["last"]:
                    agg["last"] = rec.timestamp
                case.timeline.append(TimelineEvent(rec.timestamp, rule.event, title,
                                                   f"{rec.source} @ {rec.locator}", rule.confidence,
                                                   timestamp_note=rec.timestamp_note))
            continue
        f = Finding(category="log", title=title, level=rule.level, confidence=rule.confidence, source=rec.source,
                    method=method, locator=rec.locator, timestamp=rec.timestamp, timestamp_note=rec.timestamp_note,
                    description=safe_message[:500],
                    data={"event": rule.event, "identifier": rec.identifier, "unit": rec.unit, **groups},
                    source_sha256=sha_by_source.get(rec.source))
        case.add(f, event=rule.event)
        if rec.timestamp and iface and (rule.event in UP_EVENTS or rule.event in DOWN_EVENTS):
            marks.append((rec.timestamp, iface, "up" if rule.event in UP_EVENTS else "down", rec.source))

    for agg in aggregates.values():
        rule = agg["rule"]
        desc = f"{agg['count']} record(s)"
        if agg["first"] and agg["last"]:
            desc += f" between {agg['first'].isoformat()} and {agg['last'].isoformat()}"
        case.add(Finding(category="log", title=agg["title"], level=rule.level, confidence=rule.confidence,
                         source=agg["source"], method=method, locator=agg["first_loc"], timestamp=agg["first"],
                         timestamp_note="first occurrence", description=desc,
                         data={"event": rule.event, "count": agg["count"],
                               "first": agg["first"].isoformat() if agg["first"] else None,
                               "last": agg["last"].isoformat() if agg["last"] else None, **agg["groups"]},
                         source_sha256=sha_by_source.get(agg["source"])))
    return build_intervals(marks)


def build_intervals(marks: list[tuple[datetime, str, str, str]]) -> list[dict]:
    """Pair up/down marks per interface into activation intervals (tolerating duplicates)."""
    def norm(ts: datetime) -> datetime:
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)

    by_iface: dict[str, list] = defaultdict(list)
    for m in marks:
        by_iface[m[1]].append(m)
    intervals = []
    for iface, ms in by_iface.items():
        ms.sort(key=lambda x: norm(x[0]))
        start = None
        sources: set[str] = set()
        last_up = None
        for ts, _, kind, src in ms:
            if kind == "up":
                if start is None:
                    start = ts
                last_up = ts
                sources.add(src)
            else:
                if start is not None:
                    intervals.append({"interface": iface, "start": start, "end": ts, "sources": sorted(sources | {src})})
                    start, sources = None, set()
        if start is not None:
            intervals.append({"interface": iface, "start": start, "end": None, "sources": sorted(sources),
                              "last_up_mark": last_up})
    return intervals
