"""Render the formal Linux study score as a PDF in the case-report style.

The source metrics and lifecycle inventory remain the machine-readable record.
This renderer does not read raw guest configurations, keys, or peer witness files.
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "wgforensic"))
from wgforensic.pdf_layout import (  # noqa: E402
    BLUE, LEFT, MUTED, NAVY, PAGE_H, PAGE_W, PALE, RIGHT, RULE, WIDTH,
    _Pages, _build_pdf, _pdf_string, _rgb,
)


class StudyPages(_Pages):
    def _new_page(self) -> None:
        self.ops = []
        self.pages.append(self.ops)
        self.y = 54
        self.rect(0, 0, PAGE_W, 9, NAVY)
        self.text(LEFT, 31, "WGFORENSIC  /  FORMAL STUDY REPORT", 8.2,
                  bold=True, color=BLUE)
        self.line(LEFT, 39, PAGE_W - RIGHT, 39, RULE)

    def finish(self) -> bytes:
        count = len(self.pages)
        for number, page in enumerate(self.pages, 1):
            footer = f"FORMAL LINUX STUDY  |  PAGE {number} OF {count}"
            page.append(f"{_rgb(RULE)} RG 0.6 w {LEFT:.2f} 38 m "
                        f"{PAGE_W-RIGHT:.2f} 38 l S".encode())
            page.append(f"BT /F1 7.5 Tf {_rgb(MUTED)} rg 1 0 0 1 "
                        f"{LEFT:.2f} 24 Tm (".encode()
                        + _pdf_string(footer) + b") Tj ET")
        return _build_pdf(self.pages)


def load(relative: str) -> dict:
    return json.loads((ROOT / relative).read_text(encoding="utf-8-sig"))


def metric(data: dict, claim: str, mode: str, view: str) -> dict:
    found = [m for m in data["metrics"] if
             (m["claim"], m["mode"], m["view"]) == (claim, mode, view)]
    if len(found) != 1:
        raise ValueError(f"expected one metric: {claim}/{mode}/{view}")
    return found[0]


def rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def main() -> None:
    with (ROOT / "results/run-register.csv").open(
        encoding="utf-8-sig", newline=""
    ) as stream:
        register = list(csv.DictReader(stream))
    statuses = Counter(row["status"] for row in register)
    scenarios = Counter(row["scenario_id"] for row in register
                        if row["status"] == "collected")
    if statuses != {"collected": 30, "invalid": 4} or len(scenarios) != 10 \
            or any(n != 3 for n in scenarios.values()):
        raise ValueError("run register no longer matches the formal 30-run matrix")

    v1 = load("results/formal-scoring-v1/evaluator/metrics.json")
    v2 = load("results/formal-scoring-v2/metrics.json")
    life = load("results/formal-scoring-v1/evaluator/lifecycle-summary.json")
    completed = load("results/formal-scoring-v1/analysis/completion.json")
    pcap_audit = load("results/formal-independent-pcap-audit/audit.json")
    disk = load("results/formal-disk-analysis-v1/score.json")
    reader_validation = load("results/formal-disk-analysis-v1/ext4-reader-validation.json")
    if v1["case_views"] != 45 or v2["v1_analysis_invocations"] != 108 \
            or life["post_snapshots_with_chain_records"] != 15 \
            or completed.get("invocations") != 108 \
            or completed.get("all_succeeded") is not True:
        raise ValueError("score or lifecycle source does not match the frozen study")
    if pcap_audit["captures"] != 33 or pcap_audit["matches"] != 33 \
            or pcap_audit["unanchored"] != 33 \
            or disk["population"] != 15 \
            or disk["selected_path_concordance"] != {"matching": 75, "tested": 75} \
            or reader_validation["all_match"] is not True:
        raise ValueError("post-scoring audit source does not match the study")

    claims = [
        ("Pinned package installed", "package_installed", "filesystem", v1),
        ("Readable wg0.conf present", "config_present", "filesystem", v1),
        ("Handshake initiation", "handshake_initiation", "pcap", v2),
        ("Correlated response", "handshake_response", "pcap", v2),
        ("Non-empty tunnel transport", "tunnel_transport", "pcap", v2),
    ]
    score_rows = []
    totals = Counter()
    for label, claim, mode, source in claims:
        m = metric(source, claim, mode, "main")
        if m["units"] != 30:
            raise ValueError(f"unexpected denominator: {claim}")
        score_rows.append([label, *(str(m[k]) for k in ("TP", "FP", "FN", "TN")),
                           rate(m["precision"]), rate(m["recall"]),
                           rate(m["false_positive_rate"])])
        totals.update({k: m[k] for k in ("TP", "FP", "FN", "TN")})
    if totals != {"TP": 108, "TN": 42, "FP": 0, "FN": 0}:
        raise ValueError("main-view counts changed")

    doc = StudyPages("FORMAL-LINUX-30")
    doc.y = 61
    doc.text(LEFT, doc.y, "WireGuard lifecycle study", 19, bold=True)
    doc.y += 31
    doc.paragraph("Formal Linux matrix  |  11 November 2026  |  "
                  "30 valid runs across 10 conditions", size=9,
                  color=MUTED, space_after=13)
    cards = [("VALID RUNS", 30), ("CLAIM UNITS", 150),
             ("CLI ANALYSES", 108), ("LIFECYCLE PAIRS", 15)]
    card_width = (WIDTH - 18) / 4
    for index, (label, number) in enumerate(cards):
        x = LEFT + index * (card_width + 6)
        doc.rect(x, doc.y, card_width, 53, PALE)
        doc.text(x + 9, doc.y + 7, str(number), 19,
                 bold=True, color=BLUE)
        doc.text(x + 9, doc.y + 35, label, 7.3,
                 bold=True, color=MUTED)
    doc.y += 67
    doc.paragraph(
        "This report summarizes narrow, predefined claims from controlled lab "
        "runs. It is a study-level companion to the individual case reports. "
        "Counts are run-level claim units, not packet counts or general-population "
        "accuracy estimates.")
    doc.paragraph(
        "Key result: 108 true positives and 42 true negatives across five "
        "main-view claims, with no observed false positives or false negatives "
        "under the stated capture-bounded rules. Packet timestamps are not "
        "anchored to absolute UTC.", color=BLUE)

    doc.section("1  Evidence and scoring method")
    doc.table(["EVIDENCE VIEW", "WHAT WAS SUPPLIED", "WHAT IT CAN SUPPORT"], [
        ["Main filesystem", "30 sanitized client evidence trees",
         "Current package and readable configuration state at export."],
        ["Main packet capture", "30 copied outer PCAPs",
         "Packet structure, direction, receiver-index correlation, transport."],
        ["Post-action filesystem", "15 separate client evidence trees",
         "Package/configuration state after lifecycle action."],
        ["Post-restart packet capture", "3 separate S4b PCAPs",
         "Negative packet-claim check after restart."],
    ], [125, 164, 218], font_size=7.8)
    doc.paragraph(
        "Inputs used opaque IDs. Evaluator mapping, ground truth, live-state "
        "bundles, peer witness records, and action records stayed outside the "
        "analyzer input folders. The unchanged CLI completed 108 invocations "
        "without process failure; saved outputs were scored afterward.",
        size=8.7)
    doc.paragraph(
        "Eligible unit: one run, one narrow claim, the relevant identity, and "
        "the specified main or post observation segment. Precision = TP/(TP+FP); "
        "recall = TP/(TP+FN); false-positive rate = FP/(FP+TN).",
        size=8.5, color=MUTED)

    doc.section("2  Main-view claim results")
    doc.table(["CLAIM", "TP", "FP", "FN", "TN", "PREC.", "RECALL", "FP RATE"],
              score_rows, [160, 32, 32, 32, 32, 70, 70, 79], font_size=7.8)
    doc.paragraph(
        "Each claim has 30 eligible runs. Filesystem-only and combined agree "
        "for file state; PCAP-only and combined agree for packet claims. "
        "The 15 post-action filesystem views yielded 12 TP and 3 TN for each "
        "file-state claim. Three S4b post-restart captures supplied 9 TN and "
        "0 FP across the packet claims; precision and recall are undefined "
        "for those all-negative groups.", size=8.3, line_height=11.3,
        space_after=5)

    doc._new_page()
    doc.section("3  Trace-clock finding and rule amendment")
    doc.paragraph(
        "The original v1 rule required decoded packet timestamps inside the "
        "collector's 2026 UTC trace interval. All 21 WireGuard-positive main "
        "captures instead decoded into 1970. V1 therefore rejected their "
        "network findings on time alone; its zero network recall documents a "
        "clock-domain compatibility failure.")
    doc.paragraph(
        "The dated v2 amendment rescored the saved, unchanged CLI outputs by "
        "capture membership, packet locator, type, direction, port, and handshake "
        "index. The table above uses that capture-bounded network score. No "
        "absolute packet UTC or packet-to-device timeline accuracy was scored.",
        color=BLUE)

    doc.section("4  Lifecycle observations")
    doc.paragraph(
        "Fifteen matched pre/post live and export pairs compare the same client "
        "collector views before and after the specified action. Each scenario "
        "has three valid pairs. A post value means directly observed in that "
        "view, not recovered from a disk image.", size=8.7)
    life_labels = [
        ("S3  wg-quick down", "S3"),
        ("S4a  normal reboot", "S4a"),
        ("S4b  abrupt restart", "S4b"),
        ("S5a  delete files", "S5a"),
        ("S5b  purge package", "S5b"),
    ]
    life_rows = []
    for label, key in life_labels:
        row = life["paired_live_and_export"][key]
        if row["pairs"] != 3:
            raise ValueError(f"unexpected lifecycle pair count: {key}")
        life_rows.append([label, str(row["pairs"]),
                          f"{row['pre_wg0']} -> {row['post_wg0']}",
                          f"{row['pre_package']} -> {row['post_package']}",
                          f"{row['pre_config']} -> {row['post_config']}"])
    doc.table(["ACTION", "PAIRS", "wg0", "PACKAGE", "wg0.conf"],
              life_rows, [159, 43, 80, 110, 115], font_size=8.0)
    doc.paragraph(
        "Across pairs, live wg0 fell from 15/15 to 0/15; package presence "
        "fell from 15/15 to 12/15; readable wg0.conf fell from 15/15 to 12/15. "
        "These are action-specific live/export observations, not a disk "
        "persistence or deleted-file recovery rate.", size=8.7)
    doc.paragraph(
        "All 15 lifecycle runs also have powered-off post-run snapshots with "
        "hashed four-VDI chain records. These form a separate post-mortem "
        "view; the targeted disk examination below was scored separately "
        "from the live pairs.",
        size=8.7, color=BLUE)

    doc.section("5  Independent packet dissection")
    doc.paragraph(
        "TShark 4.2.2 independently checked all 30 main captures and three "
        "S4b post-restart segments against the saved analyzer observations: "
        "33/33 segments agreed. It identified 21 initiations, 21 responses, "
        "253 non-empty transport packets, and 85 empty encrypted keepalives. "
        "This validates structural dissection, not peer authentication.",
        size=8.7)
    doc.paragraph(
        "Every segment's raw PCAP counter begins near zero, but its span "
        "does not align with the collector UTC interval. The frozen v1 "
        "reports retain their 1970 rendering with an adjacent timestamp "
        "notice; those times must not be cited as UTC events.",
        size=8.7, color=BLUE)

    doc._new_page()
    doc.section("6  Post-run disk artifacts")
    doc.paragraph(
        "The read-only examiner followed each snapshot's VDI parent chain, "
        "mapped the root LV, and read current ext4 files. It did not mount "
        "images, replay journals, or export private-key bytes. A prior "
        "derived image gave 5/5 file-hash agreement with 7-Zip.", size=8.7)
    disk_rows = []
    for label, key in life_labels:
        summary = disk["scenario_summary"][key]
        disk_rows.append([label, str(summary["runs"]),
                          str(summary["config_present"]),
                          str(summary["package_installed"]),
                          str(summary["dpkg_install"]),
                          str(summary["dpkg_purge"])])
    doc.table(["ACTION", "DISKS", "CONFIG", "PACKAGE", "INSTALL LOG", "PURGE LOG"],
              disk_rows, [180, 48, 58, 66, 79, 76], font_size=7.7)
    doc.paragraph(
        "Current disk state matched its action/checkpoint reference: "
        "configuration 12 TP, 3 TN, 0 FP/FN; package 12 TP, 3 TN, "
        "0 FP/FN. All 75 selected file or absence checks matched post-action "
        "exports. Install log entries persisted in 15/15; purge entries "
        "in the three S5b disks. Historical logs do not prove current use.",
        size=8.7)

    doc.section("7  Limits and next work")
    doc.table(["LIMIT", "INTERPRETATION"], [
        ["Packet clock", "The VirtualBox capture clock origin is unverified. "
         "22/30 host/client/peer clock checks met the subsecond criterion, "
         "but none anchors PCAP time to absolute UTC."],
        ["Claim scope", "The CLI did not ingest client live state or peer "
         "HTTP/DNS logs. It did not score authenticated completion or "
         "application actions. Encrypted transport reveals no payload type."],
        ["Disk scope", "Only current selected files were read; deleted-file "
         "recovery, journal replay, and full filesystem integrity were not "
         "measured. VDI bytes were not rehashed in this follow-up."],
        ["Population", "Three valid runs per condition. No manual examiner "
         "baseline or examiner-time comparison. Zero observed lab false "
         "positives does not imply a zero field rate."],
    ], [126, 381], font_size=7.8)
    doc.paragraph(
        "Next: fix future CLI timestamp labeling in a new tool version, "
        "establish a measured trace-clock conversion if possible, and "
        "study deleted artifacts and manual examiner performance separately.",
        color=BLUE)

    doc.section("Appendix  Source records")
    doc.paragraph(
        "Detailed narrative: report/formal-linux-scoring-results-20261111.md. "
        "Rules: docs/evidence-rules.md and docs/formal-linux-scoring-v1.md "
        "with the dated v2 timestamp amendment. Population: "
        "results/run-register.csv.", size=8.0, line_height=10.5,
        space_after=5)
    doc.paragraph(
        "Scores: results/formal-scoring-v1/evaluator/metrics.json and "
        "results/formal-scoring-v2/metrics.json. Follow-up: "
        "results/formal-independent-pcap-audit/audit.json and "
        "results/formal-disk-analysis-v1/score.json. Exact cases, claim units, "
        "and source hashes remain in the adjacent JSON/CSV records.",
        size=8.0, line_height=10.5, color=MUTED, space_after=4)
    doc.paragraph("Frozen v1 tool source SHA-256: " +
                  v2["v1_tool_source_sha256"], size=7.6, color=MUTED,
                  space_after=0)

    destination = ROOT / "results/formal-scoring-v2/report.pdf"
    destination.write_bytes(doc.finish())
    print(f"Rendered {len(doc.pages)} pages: {destination}")


if __name__ == "__main__":
    main()
