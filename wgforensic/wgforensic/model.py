"""Core data model: findings, timeline events, peers and the case container.

Every finding carries provenance (source path, locator such as line number,
offset or packet number, extraction method) and two independent
classifications:

* ``level``      - *what* the artifact proves (presence of software,
                   configuration, a handshake, or user/data activity).
* ``confidence`` - *how strongly* it proves it.
"""

from __future__ import annotations

import itertools
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

# --- evidence levels (what is proven) -------------------------------------
PRESENCE = "presence"            # software installed / existed on the system
CONFIGURATION = "configuration"  # a tunnel/peer was configured
ACTIVATION = "activation"        # a tunnel interface/service was brought up
HANDSHAKE = "handshake"          # a WireGuard handshake was attempted/completed
ACTIVITY = "activity"            # tunnel carried traffic
CONTEXT = "context"              # supporting information

LEVELS = [PRESENCE, CONFIGURATION, ACTIVATION, HANDSHAKE, ACTIVITY, CONTEXT]

# --- confidence (how strongly) ---------------------------------------------
CONFIRMED = "confirmed"  # cryptographic match or explicit, unambiguous log record
PROBABLE = "probable"    # single strong source
POSSIBLE = "possible"    # heuristic / indirect (mtime, carving, structure-only)

CONFIDENCES = [CONFIRMED, PROBABLE, POSSIBLE]

_counter = itertools.count(1)


def utc_iso(ts: datetime | None) -> str | None:
    if ts is None:
        return None
    if ts.tzinfo is None:
        return ts.isoformat() + " (local, tz unknown)"
    return ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class Finding:
    category: str                 # e.g. installation, config, persistence, log, network, runtime
    title: str
    level: str
    confidence: str
    source: str                   # path inside evidence, pcap file, or live command
    method: str                   # parser / technique that produced the finding
    description: str = ""
    locator: str | None = None    # line number, byte offset, packet number ...
    timestamp: datetime | None = None
    timestamp_note: str | None = None  # e.g. "file mtime", "log record", "packet time"
    data: dict[str, Any] = field(default_factory=dict)
    source_sha256: str | None = None
    id: str = field(default_factory=lambda: f"F{next(_counter):05d}")

    def to_dict(self) -> dict[str, Any]:
        # asdict deep-copies before timestamp conversion. ZoneInfo objects
        # loaded from a forensic TZif file cannot be pickled/deep-copied.
        d = dict(vars(self))
        d["timestamp"] = utc_iso(self.timestamp)
        return d


@dataclass
class TimelineEvent:
    timestamp: datetime
    event: str
    description: str
    source: str
    confidence: str
    finding_id: str | None = None
    timestamp_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = dict(vars(self))
        d["timestamp"] = utc_iso(self.timestamp)
        return d


@dataclass
class Peer:
    """A WireGuard peer (or local interface key) learned from any source."""

    public_key: str
    role: str                       # "peer" or "interface"
    name: str | None = None         # interface / tunnel / connection name
    endpoint: str | None = None
    allowed_ips: list[str] = field(default_factory=list)
    has_psk: bool = False
    sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceItem:
    kind: str           # disk-image, directory, pcap, live, journal-json
    path: str
    sha256: str | None
    size: int | None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Case:
    case_id: str
    examiner: str
    created: datetime
    tool_version: str
    os_profile: str = "unknown"
    evidence: list[EvidenceItem] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    peers: dict[str, Peer] = field(default_factory=dict)
    sessions: list[dict[str, Any]] = field(default_factory=list)      # pcap sessions
    correlations: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    redacted: bool = True

    # -- helpers --------------------------------------------------------
    def add(self, finding: Finding, event: str | None = None) -> Finding:
        self.findings.append(finding)
        if event and finding.timestamp is not None:
            self.timeline.append(
                TimelineEvent(
                    timestamp=finding.timestamp,
                    event=event,
                    description=finding.title,
                    source=f"{finding.source}" + (f" @ {finding.locator}" if finding.locator else ""),
                    confidence=finding.confidence,
                    finding_id=finding.id,
                    timestamp_note=finding.timestamp_note,
                )
            )
        return finding

    def add_peer(self, peer: Peer) -> Peer:
        existing = self.peers.get(peer.public_key)
        if existing is None:
            self.peers[peer.public_key] = peer
            return peer
        for attr in ("name", "endpoint"):
            if not getattr(existing, attr) and getattr(peer, attr):
                setattr(existing, attr, getattr(peer, attr))
        if existing.role != peer.role and peer.role == "interface":
            existing.role = "interface"
        existing.has_psk = existing.has_psk or peer.has_psk
        for ip in peer.allowed_ips:
            if ip not in existing.allowed_ips:
                existing.allowed_ips.append(ip)
        for s in peer.sources:
            if s not in existing.sources:
                existing.sources.append(s)
        return existing

    def warn(self, msg: str) -> None:
        if msg not in self.warnings:
            self.warnings.append(msg)

    def sorted_timeline(self) -> list[TimelineEvent]:
        # Unknown local times cannot safely be interleaved with UTC events.
        known = [e for e in self.timeline if e.timestamp.tzinfo is not None]
        unknown = [e for e in self.timeline if e.timestamp.tzinfo is None]
        return sorted(known, key=lambda e: e.timestamp.astimezone(timezone.utc)) + sorted(
            unknown, key=lambda e: e.timestamp
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "examiner": self.examiner,
            "created": utc_iso(self.created),
            "tool_version": self.tool_version,
            "os_profile": self.os_profile,
            "redacted": self.redacted,
            "evidence": [e.to_dict() for e in self.evidence],
            "findings": [f.to_dict() for f in self.findings],
            "timeline": [e.to_dict() for e in self.sorted_timeline()],
            "peers": [p.to_dict() for p in self.peers.values()],
            "sessions": self.sessions,
            "correlations": self.correlations,
            "warnings": self.warnings,
        }
