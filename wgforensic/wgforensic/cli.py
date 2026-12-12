"""Command-line entry point for read-only WireGuard case analysis."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import __version__
from .evidence import open_evidence, sha256_file
from .model import Case, EvidenceItem
from .parsers.linux import collect_linux
from .parsers.windows import collect_windows
from .pcap import CaptureError, collect_pcap
from .pdf_layout import render_case_pdf
from .redaction import assert_redacted
from .report import write_reports


def _timezone(text: str | None):
    if text is None:
        return None
    if text.upper() in ("UTC", "Z"):
        return timezone.utc
    match = re.fullmatch(r"([+-])(\d{2}):(\d{2})", text)
    if match:
        hours, minutes = int(match[2]), int(match[3])
        if hours > 23 or minutes > 59:
            raise ValueError("UTC offset must be within ±23:59")
        delta = timedelta(hours=hours, minutes=minutes)
        return timezone(delta if match[1] == "+" else -delta)
    try:
        return ZoneInfo(text)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"unknown timezone {text!r}; use IANA name or +HH:MM offset") from exc


def _inside(path: str, root: str) -> bool:
    try:
        return os.path.normcase(os.path.commonpath((os.path.realpath(path), os.path.realpath(root)))) == os.path.normcase(os.path.realpath(root))
    except ValueError:
        return False


def _case(args) -> Case:
    return Case(case_id=args.case_id, examiner=args.examiner,
                created=datetime.now(timezone.utc), tool_version=__version__, os_profile="linux")


def analyze(args) -> int:
    if not (args.root or args.image or args.pcap):
        raise ValueError("provide at least one of --root, --image, or --pcap")
    if args.root and _inside(args.output, args.root):
        raise ValueError("output directory must be outside the evidence directory")
    if args.image and os.path.realpath(args.output) == os.path.realpath(args.image):
        raise ValueError("output path must differ from evidence image")
    if args.pcap and os.path.realpath(args.output) == os.path.realpath(args.pcap):
        raise ValueError("output path must differ from evidence capture")
    if args.root and not os.path.isdir(args.root):
        raise ValueError(f"evidence directory not found: {args.root}")
    if args.image and not os.path.isfile(args.image):
        raise ValueError(f"evidence image not found: {args.image}")
    if args.pcap and not os.path.isfile(args.pcap):
        raise ValueError(f"capture not found: {args.pcap}")
    if (args.partition is not None or args.offset is not None) and not args.image:
        raise ValueError("--partition and --offset require --image")
    if args.partition is not None and args.offset is not None:
        raise ValueError("choose either --partition or --offset")
    case = _case(args)
    if args.root or args.image:
        fs = open_evidence(root=args.root, image=args.image, offset=args.offset, partition=args.partition)
        if fs is None:
            raise ValueError("could not open evidence")
        try:
            source = os.path.abspath(args.root or args.image)
            if args.image:
                case.evidence.append(EvidenceItem("disk-image", source, sha256_file(source), os.path.getsize(source),
                                                  note=args.evidence_note))
            else:
                case.evidence.append(EvidenceItem("directory", source, None, None,
                                                  args.evidence_note or "Individual files read by parsers are hashed below."))
            ctx = collect_linux(case, fs, redact=True, tz=_timezone(args.tz))
            for path, digest in sorted(ctx.sha.items()):
                meta = fs.stat(path)
                case.evidence.append(EvidenceItem("extracted-file", path, digest, meta.size if meta else None))
        finally:
            fs.close()
    if args.pcap:
        collect_pcap(case, args.pcap)
    files = write_reports(case.to_dict(), args.output)
    print(f"Case {case.case_id}: {len(case.findings)} finding(s), {len(case.warnings)} warning(s)")
    for file in files:
        print(file)
    return 0


def analyze_windows(args) -> int:
    if not os.path.isdir(args.root):
        raise ValueError(f"Windows evidence directory not found: {args.root}")
    if _inside(args.output, args.root):
        raise ValueError("output directory must be outside the evidence directory")
    case = _case(args)
    case.os_profile = "windows"
    fs = open_evidence(root=args.root)
    try:
        case.evidence.append(EvidenceItem("directory", os.path.abspath(args.root), None, None,
                                          args.evidence_note or "Windows live acquisition bundle"))
        for path, digest in sorted(collect_windows(case, fs).items()):
            meta = fs.stat(path)
            case.evidence.append(EvidenceItem("extracted-file", path, digest, meta.size if meta else None))
    finally:
        fs.close()
    if args.pcap:
        if not os.path.isfile(args.pcap):
            raise ValueError(f"capture not found: {args.pcap}")
        collect_pcap(case, args.pcap)
    files = write_reports(case.to_dict(), args.output)
    print(f"Case {case.case_id}: {len(case.findings)} finding(s), {len(case.warnings)} warning(s)")
    for file in files:
        print(file)
    return 0


def regenerate(args) -> int:
    source = Path(args.case)
    if source.is_dir():
        source = source / "case.json"
    if not source.is_file():
        raise ValueError(f"case JSON not found: {source}")
    output = Path(args.output) if args.output else source.parent
    if output.resolve() == source.resolve():
        raise ValueError("output directory cannot be the case JSON file")
    data = json.loads(source.read_text(encoding="utf-8"))
    required = ("case_id", "examiner", "created", "os_profile", "redacted", "evidence", "findings", "timeline")
    if not isinstance(data, dict) or any(k not in data for k in required):
        raise ValueError("invalid case JSON")
    if data["redacted"] is not True:
        raise ValueError("refusing to export an unredacted case")
    context_path = source.parent / "report-context.json"
    context = json.loads(context_path.read_text(encoding="utf-8")) if context_path.is_file() else None
    assert_redacted(data, context)
    if args.pdf_only:
        output.mkdir(parents=True, exist_ok=True)
        pdf_path = output / "report.pdf"
        pdf_path.write_bytes(render_case_pdf(data, context))
        print(pdf_path)
        return 0
    files = write_reports(data, output, context=context)
    for file in files:
        print(file)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="wgforensic", description="WireGuard forensic artifact analysis")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("analyze", help="Analyze Linux disk or extracted files and optional PCAP")
    evidence = run.add_mutually_exclusive_group()
    evidence.add_argument("--root", help="Directory containing an extracted Linux filesystem")
    evidence.add_argument("--image", help="Raw or E01 disk image (requires optional libraries)")
    run.add_argument("--pcap", help="PCAP or PCAPNG capture")
    run.add_argument("--partition", type=int, help="Partition index within a disk image")
    run.add_argument("--offset", type=int, help="Filesystem byte offset within a disk image")
    run.add_argument("--tz", help="Evidence timezone: IANA name, UTC, or +HH:MM offset")
    run.add_argument("--case-id", default="case-001")
    run.add_argument("--examiner", default="Forensic Analyst")
    run.add_argument("--evidence-note", default="", help="Acquisition or transformation note stored in the case manifest")
    run.add_argument("--output", required=True)
    run.set_defaults(handler=analyze)
    win = commands.add_parser("analyze-windows", help="Analyze a Windows live collection bundle")
    win.add_argument("--root", required=True, help="Collect-WindowsWireGuard.ps1 output directory")
    win.add_argument("--pcap", help="Outer-network PCAP or PCAPNG capture")
    win.add_argument("--case-id", default="windows-case-001")
    win.add_argument("--examiner", default="Forensic Analyst")
    win.add_argument("--evidence-note", default="")
    win.add_argument("--output", required=True)
    win.set_defaults(handler=analyze_windows)
    report = commands.add_parser("report", help="Regenerate exports from a redacted case JSON")
    report.add_argument("--case", required=True, help="case.json or directory containing it")
    report.add_argument("--output", help="Output directory (default: source case directory)")
    report.add_argument("--pdf-only", action="store_true", help="Regenerate only report.pdf from saved case JSON and optional report-context.json")
    report.set_defaults(handler=regenerate)
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (OSError, ValueError, RuntimeError, CaptureError) as exc:
        print(f"wgforensic: {exc}", file=sys.stderr)
        return 2
