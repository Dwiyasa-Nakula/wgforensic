"""Dependency-free, paginated PDF presentation of a redacted case.

The JSON case remains the complete machine-readable record. This module turns
its existing observations into a readable investigator report without adding
new forensic claims.
"""

from __future__ import annotations

import collections
from typing import Any


PAGE_W, PAGE_H = 595, 842  # A4, points
LEFT, RIGHT, TOP, BOTTOM = 44, 44, 54, 52
WIDTH = PAGE_W - LEFT - RIGHT
NAVY = (0.09, 0.16, 0.24)
BLUE = (0.04, 0.37, 0.47)
MUTED = (0.34, 0.40, 0.46)
PALE = (0.92, 0.96, 0.97)
STRIPE = (0.97, 0.98, 0.99)
RULE = (0.79, 0.84, 0.87)
WHITE = (1.0, 1.0, 1.0)


def _display(value: Any) -> str:
    value = str(value if value is not None else "")
    return (value.replace("\u2192", " -> ").replace("\u2190", " <- ")
            .replace("\u2013", "-").replace("\u2014", "-")
            .replace("\u2026", "...").replace("\u00a0", " ")
            .replace("\t", " ").replace("\r", " ").strip())


def _short_path(path: str) -> str:
    value = _display(path).replace("\\", "/")
    if len(value) <= 92:
        return value
    for marker in ("/var/", "/etc/", "/tmp/", "/usr/", "/vm-data/"):
        index = value.find(marker)
        if index >= 0 and len(value[index:]) < len(value):
            value = "..." + value[index:]
            break
    return value if len(value) <= 115 else "..." + value[-112:]


def _width(text: str, size: float, bold: bool = False) -> float:
    # Conservative estimates for Helvetica's standard Latin glyph widths.
    units = 0.0
    for char in text:
        if char in "ilI.,:;!'|":
            units += 0.28
        elif char in "mwMW@%":
            units += 0.82
        elif char.isspace():
            units += 0.29
        elif char.isupper():
            units += 0.67
        else:
            units += 0.54
    return units * size * (1.04 if bold else 1.0)


def _wrap(text: str, max_width: float, size: float, bold: bool = False) -> list[str]:
    text = _display(text)
    if not text:
        return [""]
    lines: list[str] = []
    for paragraph in text.split("\n"):
        if not paragraph:
            lines.append("")
            continue
        current = ""
        for word in paragraph.split():
            candidate = f"{current} {word}" if current else word
            if _width(candidate, size, bold) <= max_width:
                current = candidate
                continue
            if current:
                lines.append(current)
                current = ""
            if _width(word, size, bold) <= max_width:
                current = word
                continue
            chunk = ""
            for char in word:
                if chunk and _width(chunk + char, size, bold) > max_width:
                    lines.append(chunk)
                    chunk = char
                else:
                    chunk += char
            current = chunk
        if current:
            lines.append(current)
    return lines or [""]


def _rgb(color: tuple[float, float, float]) -> str:
    return " ".join(f"{part:.3f}" for part in color)


def _pdf_string(text: str) -> bytes:
    encoded = _display(text).encode("cp1252", "replace")
    return encoded.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


class _Pages:
    def __init__(self, case_id: str):
        self.case_id = _display(case_id)
        self.pages: list[list[bytes]] = []
        self.ops: list[bytes] = []
        self.y = TOP
        self._new_page()

    def _new_page(self) -> None:
        self.ops = []
        self.pages.append(self.ops)
        self.y = TOP
        self.rect(0, 0, PAGE_W, 9, NAVY)
        self.text(LEFT, 31, "WGFORENSIC  /  CASE REPORT", 8.2, bold=True, color=BLUE)
        self.line(LEFT, 39, PAGE_W - RIGHT, 39, RULE)

    def ensure(self, height: float) -> None:
        if self.y + height > PAGE_H - BOTTOM:
            self._new_page()

    def rect(self, x: float, top: float, width: float, height: float,
             fill: tuple[float, float, float]) -> None:
        self.ops.append(f"{_rgb(fill)} rg {x:.2f} {PAGE_H-top-height:.2f} "
                        f"{width:.2f} {height:.2f} re f".encode())

    def line(self, x1: float, top1: float, x2: float, top2: float,
             color: tuple[float, float, float]) -> None:
        self.ops.append(f"{_rgb(color)} RG 0.6 w {x1:.2f} {PAGE_H-top1:.2f} m "
                        f"{x2:.2f} {PAGE_H-top2:.2f} l S".encode())

    def text(self, x: float, top: float, value: str, size: float = 9,
             bold: bool = False, color: tuple[float, float, float] = NAVY) -> None:
        font = "F2" if bold else "F1"
        self.ops.append(f"BT /{font} {size:.2f} Tf {_rgb(color)} rg "
                        f"1 0 0 1 {x:.2f} {PAGE_H-top-size:.2f} Tm (".encode()
                        + _pdf_string(value) + b") Tj ET")

    def paragraph(self, value: str, size: float = 9, line_height: float = 12.4,
                  color: tuple[float, float, float] = NAVY, space_after: float = 9) -> None:
        lines = _wrap(value, WIDTH, size)
        self.ensure(len(lines) * line_height + space_after)
        for line in lines:
            self.text(LEFT, self.y, line, size, color=color)
            self.y += line_height
        self.y += space_after

    def section(self, title: str) -> None:
        # Keep the section title with its first table row or paragraph.
        self.ensure(90)
        self.y += 11
        self.text(LEFT, self.y, title, 12.4, bold=True, color=BLUE)
        self.y += 23
        self.line(LEFT, self.y, PAGE_W - RIGHT, self.y, RULE)
        self.y += 10

    def table(self, headers: list[str], rows: list[list[str]],
              widths: list[float], font_size: float = 8.2) -> None:
        if len(headers) != len(widths) or any(len(row) != len(widths) for row in rows):
            raise ValueError("PDF table column mismatch")
        if abs(sum(widths) - WIDTH) > 0.1:
            raise ValueError("PDF table widths must fill content width")

        def header() -> None:
            self.ensure(30)
            self.rect(LEFT, self.y, WIDTH, 25, NAVY)
            x = LEFT
            for label, width in zip(headers, widths):
                self.text(x + 7, self.y + 6, label, 8, bold=True, color=WHITE)
                x += width
            self.y += 25

        if rows:
            first = [_wrap(cell, width - 14, font_size)
                     for cell, width in zip(rows[0], widths)]
            self.ensure(25 + max(len(lines) for lines in first) * 11.2 + 13)
        header()
        for index, row in enumerate(rows):
            wrapped = [_wrap(cell, width - 14, font_size) for cell, width in zip(row, widths)]
            height = max(len(lines) for lines in wrapped) * 11.2 + 13
            if self.y + height > PAGE_H - BOTTOM:
                self._new_page()
                header()
            if index % 2 == 0:
                self.rect(LEFT, self.y, WIDTH, height, STRIPE)
            x = LEFT
            for lines, width in zip(wrapped, widths):
                for line_no, value in enumerate(lines):
                    self.text(x + 7, self.y + 6 + line_no * 11.2,
                              value, font_size)
                x += width
            self.y += height
            self.line(LEFT, self.y, PAGE_W - RIGHT, self.y, RULE)
        self.y += 8

    def finish(self) -> bytes:
        count = len(self.pages)
        for number, page in enumerate(self.pages, 1):
            footer = f"CASE {self.case_id}  |  PAGE {number} OF {count}"
            page.append(f"{_rgb(RULE)} RG 0.6 w {LEFT:.2f} 38 m "
                        f"{PAGE_W-RIGHT:.2f} 38 l S".encode())
            page.append(f"BT /F1 7.5 Tf {_rgb(MUTED)} rg 1 0 0 1 {LEFT:.2f} 24 Tm (".encode()
                        + _pdf_string(footer) + b") Tj ET")
        return _build_pdf(self.pages)


def _build_pdf(pages: list[list[bytes]]) -> bytes:
    objects: list[bytes] = [b"<< /Type /Catalog /Pages 2 0 R >>"]
    page_ids = " ".join(f"{5 + 2 * i} 0 R" for i in range(len(pages)))
    objects.append(f"<< /Type /Pages /Kids [{page_ids}] /Count {len(pages)} >>".encode())
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    for page in pages:
        stream = b"\n".join(page) + b"\n"
        stream_id = len(objects) + 2
        objects.append((f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                        f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                        f"/Contents {stream_id} 0 R >>").encode())
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode()
                       + stream + b"endstream")
    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for number, obj in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
                  f"startxref\n{xref}\n%%EOF\n".encode())
    return bytes(output)


_ROLES = {
    "Acquisition directory": (
        "Root folder for extracted or collected files.",
        "Establishes which copied files were available to the parser.",
        "The folder itself has no SHA-256; inspect file hashes and acquisition manifest."
    ),
    "Disk image": (
        "Bitwise disk source supplied to the analyzer.",
        "Preserves post-mortem filesystem state for later verification.",
        "An image hash does not show that the filesystem is consistent."
    ),
    "APT history": (
        "Package-manager transaction history.",
        "Dates a request to install or remove WireGuard tools.",
        "A command record alone does not prove a tunnel was used."
    ),
    "dpkg log": (
        "Package state-change log.",
        "Corroborates installation transitions and their times.",
        "Installed software is not evidence of a handshake."
    ),
    "Package status": (
        "Package database at acquisition.",
        "Shows whether WireGuard tools were registered as installed.",
        "A current status does not reconstruct all prior activity."
    ),
    "WireGuard configuration": (
        "Interface and peer settings, including public keys and endpoints.",
        "Connects candidate peer identities to addresses and captures.",
        "A saved configuration does not establish activation or contact."
    ),
    "System journal": (
        "System and service event records.",
        "Provides timed context for module, service, and shutdown observations.",
        "Coverage and structural integrity must be checked per file."
    ),
    "Text system log": (
        "Plain-text system event records.",
        "May corroborate service or interface activity.",
        "Log retention and parsing coverage limit absence claims."
    ),
    "Packet capture": (
        "Outer UDP packets with timestamps, source/destination IPs, and ports.",
        "Shows handshake-shaped packets and encrypted traffic direction.",
        "Encrypted payload and user activity are not visible from outer PCAP alone."
    ),
    "Other extracted file": (
        "Additional file read from the acquired filesystem.",
        "Adds context to the case inventory.",
        "Inspect its finding and source locator before drawing a conclusion."
    ),
}


def _role(item: dict) -> str:
    path = _display(item.get("path", "")).replace("\\", "/").lower()
    kind = item.get("kind")
    if kind == "pcap" or path.endswith((".pcap", ".pcapng")):
        return "Packet capture"
    if kind == "disk-image":
        return "Disk image"
    if kind == "directory":
        return "Acquisition directory"
    if path.endswith("/var/log/apt/history.log"):
        return "APT history"
    if path.endswith("/var/log/dpkg.log"):
        return "dpkg log"
    if path.endswith("/var/lib/dpkg/status"):
        return "Package status"
    if "/var/log/journal/" in path and (path.endswith(".journal") or path.endswith(".journal~")):
        return "System journal"
    if path.endswith("/var/log/syslog"):
        return "Text system log"
    if path.endswith((".conf", ".nmconnection")) and "wireguard" in path:
        return "WireGuard configuration"
    return "Other extracted file"


_LEVELS = {
    "presence": "Software or file presence; does not establish tunnel use.",
    "configuration": "Peer or interface settings; does not establish contact.",
    "activation": "Interface/service activity; does not prove a handshake.",
    "handshake": "Packet or log observation; endpoint corroboration is needed for completion.",
    "activity": "Encrypted transport or related activity; payload type remains unknown.",
    "context": "Supporting inventory or timing; not a connection count."
}


def _network_rows(findings: list[dict]) -> list[list[str]]:
    flows = collections.Counter()
    for finding in findings:
        details = finding.get("data") or {}
        source, destination = details.get("source_ip"), details.get("destination_ip")
        if not source or not destination:
            continue
        left = f"{source}:{details.get('source_port', '?')}"
        right = f"{destination}:{details.get('destination_port', '?')}"
        flows[(left, right)] += 1
    return [[src, dst, str(count)] for (src, dst), count in flows.most_common(8)]


def _finding_priority(finding: dict) -> int:
    category = str(finding.get("category") or "").lower()
    level = str(finding.get("level") or "").lower()
    if level == "handshake":
        return 0
    if level == "activity":
        return 1
    if level == "configuration":
        return 2
    if level == "activation":
        return 3
    if category in ("installation", "package"):
        return 4
    if level == "presence":
        return 5
    return 6


def _summary_observations(findings: list[dict], limit: int = 12) -> list[dict]:
    # Stable ordering keeps packet chronology and prevents inventory-only cases
    # from displacing the most relevant network and configuration observations.
    indexed = list(enumerate(findings))
    return [finding for _, finding in sorted(
        indexed, key=lambda pair: (_finding_priority(pair[1]), pair[0]))[:limit]]


def render_case_pdf(data: dict, context: dict | None = None) -> bytes:
    if data.get("redacted") is not True:
        raise ValueError("refusing to render an unredacted case")
    context = context or {}
    if context and context.get("case_id") != data.get("case_id"):
        raise ValueError("report context case_id does not match case JSON")
    findings = data.get("findings", [])
    evidence = data.get("evidence", [])
    timeline = data.get("timeline", [])
    warnings = data.get("warnings", [])
    correlations = data.get("correlations", [])
    doc = _Pages(str(data["case_id"]))

    doc.y = 61
    doc.text(LEFT, doc.y, "WireGuard forensic case", 19, bold=True)
    doc.y += 30
    doc.paragraph(f"{data['case_id']}  |  {data['os_profile']}  |  "
                  f"Examiner: {data['examiner']}  |  Case created: {data['created']}",
                  size=9, color=MUTED, space_after=11)
    metrics = [("FINDINGS", len(findings)), ("EVIDENCE ITEMS", len(evidence)),
               ("TIMELINE EVENTS", len(timeline)), ("WARNINGS", len(warnings))]
    card_width = (WIDTH - 18) / 4
    for index, (label, number) in enumerate(metrics):
        x = LEFT + index * (card_width + 6)
        doc.rect(x, doc.y, card_width, 53, PALE)
        doc.text(x + 9, doc.y + 7, str(number), 19, bold=True, color=BLUE)
        doc.text(x + 9, doc.y + 35, label, 7.3, bold=True, color=MUTED)
    doc.y += 68
    doc.paragraph("This PDF explains the role of each evidence source and presents the "
                  "observations in a readable order. Counts describe records, not "
                  "independent connections or a measured accuracy rate.")
    if context.get("scope"):
        doc.paragraph(context["scope"], color=BLUE)

    doc.section("1  What the evidence files mean")
    groups = collections.Counter(_role(item) for item in evidence)
    group_rows = []
    for name in _ROLES:
        if name not in groups:
            continue
        what, why, limit = _ROLES[name]
        group_rows.append([f"{name}  ({groups[name]})", f"{what} {why}", limit])
    doc.table(["FILE TYPE", "WHY AN INVESTIGATOR USES IT", "INTERPRETATION LIMIT"],
              group_rows, [112, 214, 181], font_size=7.8)
    doc.paragraph("The evidence register at the end lists every file and SHA-256 that "
                  "the analyzer recorded. For complete structured fields, use case.json.",
                  size=8.5, color=MUTED)
    if context.get("related_artifacts"):
        doc.section("Linked case files beyond parser inputs")
        doc.table(["FILE", "WHAT IT RECORDS / WHY IT MATTERS", "LIMIT"],
                  [[str(x.get("file", "")), str(x.get("value", "")),
                    str(x.get("limit", ""))] for x in context["related_artifacts"]],
                  [150, 198, 159], font_size=7.8)

    doc.section("2  What the findings support")
    counts = collections.Counter(str(item.get("level") or "unknown") for item in findings)
    level_rows = [[level.title(), str(counts[level]), meaning]
                  for level, meaning in _LEVELS.items() if counts[level]]
    if level_rows:
        doc.table(["CLAIM LEVEL", "COUNT", "MEANING"], level_rows, [103, 50, 354])
    doc.paragraph("A candidate MAC1 match links packet bytes to a possible receiver "
                  "public key. It does not authenticate the sender. A packet source IP "
                  "is an outer-network address; a WireGuard tunnel IP is a separate address.",
                  size=8.5, color=MUTED)
    flows = _network_rows(findings)
    if flows:
        doc.section("3  Packet-observed source and destination IPs")
        doc.table(["OUTER SOURCE IP:PORT", "OUTER DESTINATION IP:PORT", "FINDINGS"],
                  flows, [202, 228, 77])
        doc.paragraph("Rows summarize network findings, not raw packet counts. "
                      "Private lab addresses do not establish a public Internet IP.",
                      size=8.5, color=MUTED)
    if context.get("network_roles"):
        doc.section("Address roles in this lab")
        doc.table(["ADDRESS ROLE", "VALUE", "HOW TO READ IT"],
                  [[str(x.get("role", "")), str(x.get("value", "")),
                    str(x.get("meaning", ""))] for x in context["network_roles"]],
                  [116, 155, 236], font_size=7.8)

    doc.section("4  Investigative highlights")
    selected = _summary_observations(findings)
    highlight_rows = []
    for finding in selected:
        title = str(finding.get("title") or "")
        loc = finding.get("locator")
        source = _short_path(str(finding.get("source") or ""))
        if loc:
            source += f" @ {loc}"
        meaning = _LEVELS.get(str(finding.get("level") or ""), "Review source and method.")
        highlight_rows.append([str(finding.get("id") or ""), title,
                               f"{meaning} Source: {source}"])
    if highlight_rows:
        doc.table(["ID", "OBSERVATION", "WHY IT MATTERS / SOURCE"],
                  highlight_rows, [46, 221, 240], font_size=7.7)
    if len(findings) > len(selected):
        doc.paragraph(f"Showing {len(selected)} highlights of {len(findings)} findings. "
                      "The complete indexed list appears later in this PDF.",
                      size=8.5, color=MUTED)

    if context.get("validation"):
        doc.section("5  Independent checks and case limits")
        doc.table(["CHECK", "RESULT", "WHY IT MATTERS"],
                  [[str(x.get("check", "")), str(x.get("result", "")),
                    str(x.get("meaning", ""))] for x in context["validation"]],
                  [116, 192, 199], font_size=7.8)
    if context.get("limitations"):
        for note in context["limitations"]:
            doc.paragraph(f"Limit: {note}", size=8.5, color=MUTED, space_after=5)

    doc.section("6  Timeline")
    if timeline:
        rows = []
        for event in timeline:
            source = _short_path(str(event.get("source") or ""))
            note = str(event.get("timestamp_note") or "")
            rows.append([str(event.get("timestamp") or ""), str(event.get("event") or ""),
                         f"{event.get('description') or ''}  |  {source}"
                         + (f"  |  {note}" if note else "")])
        doc.table(["TIME", "EVENT", "OBSERVATION / SOURCE"], rows,
                  [132, 115, 260], font_size=7.6)
    else:
        doc.paragraph("No timed events were extracted for this case.")

    doc.section("7  Packet correlations")
    if correlations:
        rows = []
        for item in correlations:
            packet = f"{item.get('initiation_packet', '?')} -> {item.get('response_packet', '?')}"
            public = (item.get("initiator_candidate_receiver_public_key")
                      or item.get("candidate_receiver_public_key") or "")
            rows.append([packet, str(item.get("type") or ""),
                         f"Candidate key: {public}. Authentication proven: "
                         f"{item.get('authentication_proven', False)}."])
        doc.table(["PACKETS", "OBSERVED LINK", "LIMIT"], rows, [76, 137, 294], font_size=7.8)
    else:
        doc.paragraph("No packet correlation was recorded.")

    doc.section("8  Warnings and interpretation")
    if warnings:
        doc.paragraph(f"{len(warnings)} analyzer warning(s) are retained. "
                      "They may limit coverage or confidence; the first entries are below.",
                      size=8.7)
        for warning in warnings[:8]:
            doc.paragraph(f"- {warning}", size=8, line_height=11, space_after=3)
        if len(warnings) > 8:
            doc.paragraph(f"All {len(warnings)} warnings are preserved in case.json.",
                          size=8.5, color=MUTED)
    else:
        doc.paragraph("No analyzer warning was recorded. This is not a filesystem "
                      "integrity or acquisition-completeness certificate.", size=8.7)

    doc.section("Appendix A  Evidence register")
    evidence_rows = []
    for number, item in enumerate(evidence, 1):
        digest = str(item.get("sha256") or "not recorded")
        size = item.get("size")
        label = f"E{number:03d}  {_role(item)}"
        evidence_rows.append([label, _short_path(str(item.get("path") or "")),
                              f"SHA-256: {digest}" + (f"  |  {size} bytes" if size is not None else "")])
    if evidence_rows:
        doc.table(["REF / TYPE", "FILE OR DIRECTORY", "INTEGRITY / SIZE"],
                  evidence_rows, [112, 199, 196], font_size=7.3)
    else:
        doc.paragraph("No evidence items were recorded.")

    doc.section("Appendix B  Finding index")
    finding_rows = []
    for finding in findings:
        level = f"{finding.get('level', '?')} / {finding.get('confidence', '?')}"
        source = _short_path(str(finding.get("source") or ""))
        locator = finding.get("locator")
        when = finding.get("timestamp")
        if locator:
            source += f" @ {locator}"
        if when:
            source += f"  |  {when}"
        finding_rows.append([str(finding.get("id") or ""), str(finding.get("title") or ""),
                             f"{level}. {source}"])
    if finding_rows:
        doc.table(["ID", "FINDING", "LEVEL / SOURCE / TIME"],
                  finding_rows, [46, 219, 242], font_size=7.2)
    else:
        doc.paragraph("No findings were extracted.")

    doc.paragraph("Source locators, methods, hashes, raw structured fields, and all "
                  "warnings remain available in case.json and evidence-manifest.json. "
                  "This PDF is an explanatory view of those saved records.",
                  size=8.2, color=MUTED)
    return doc.finish()
