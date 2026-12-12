"""Deterministic, dependency-free case exports."""

from __future__ import annotations

import csv
import html
import json
import os
from pathlib import Path

from .pdf_layout import render_case_pdf
from .redaction import assert_redacted


def _json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, default=str)


def _table(headers: tuple[str, ...], rows: list[dict]) -> str:
    head = "".join(f"<th>{html.escape(k)}</th>" for k in headers)
    body = []
    for row in rows:
        cells = "".join(f"<td>{html.escape(str(row.get(k) or ''))}</td>" for k in headers)
        body.append(f"<tr>{cells}</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _html_report(data: dict) -> str:
    summary = (f"<p>Case <strong>{html.escape(str(data['case_id']))}</strong> · "
               f"Examiner {html.escape(str(data['examiner']))} · "
               f"Created {html.escape(str(data['created']))} · "
               f"OS {html.escape(str(data['os_profile']))}</p>")
    evidence = _table(("kind", "path", "sha256", "size", "note"), data.get("evidence", []))
    findings = []
    for finding in data.get("findings", []):
        safe_title = html.escape(str(finding.get("title", "")))
        safe_source = html.escape(str(finding.get("source", "")))
        safe_locator = html.escape(str(finding.get("locator") or ""))
        safe_details = html.escape(_json(finding))
        findings.append(f"<details><summary><strong>{html.escape(str(finding.get('id')))}</strong> "
                        f"{safe_title} <span class='meta'>[{html.escape(str(finding.get('level')))}; "
                        f"{html.escape(str(finding.get('confidence')))}] {safe_source} {safe_locator}</span>"
                        f"</summary><pre>{safe_details}</pre></details>")
    timeline = _table(("timestamp", "event", "description", "source", "confidence", "timestamp_note"),
                      data.get("timeline", []))
    warnings = "".join(f"<li>{html.escape(str(w))}</li>" for w in data.get("warnings", []))
    correlations = f"<pre>{html.escape(_json(data.get('correlations', [])))}</pre>"
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>WireGuard forensic case {html.escape(str(data['case_id']))}</title>"
            "<style>body{font:15px/1.5 system-ui,sans-serif;max-width:1100px;margin:auto;padding:2rem;color:#17212b}"
            "table{border-collapse:collapse;width:100%;display:block;overflow:auto}th,td{border:1px solid #cbd5df;padding:.45rem;text-align:left;vertical-align:top}"
            "th{background:#eef3f8}details{border:1px solid #cbd5df;margin:.5rem 0;padding:.6rem}"
            "summary{cursor:pointer}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f6fa;padding:1rem}"
            ".meta{color:#52616f}h2{margin-top:2rem}</style></head><body>"
            f"<h1>WireGuard forensic case report</h1>{summary}"
            "<p>Packet observations and key matches are interpreted using the evidence rules; "
            "a matching MAC1 alone does not authenticate a peer or establish user activity.</p>"
            f"<h2>Evidence</h2>{evidence}<h2>Findings ({len(findings)})</h2>{''.join(findings)}"
            f"<h2>Timeline</h2>{timeline}<h2>Correlations</h2>{correlations}"
            f"<h2>Warnings</h2><ul>{warnings}</ul></body></html>")


def write_reports(data: dict, output: str | os.PathLike[str],
                  context: dict | None = None) -> list[Path]:
    output = Path(output)
    if context is None:
        context_path = output / "report-context.json"
        context = json.loads(context_path.read_text(encoding="utf-8")) if context_path.is_file() else None
    assert_redacted(data, context)
    pdf_bytes = render_case_pdf(data, context)
    output.mkdir(parents=True, exist_ok=True)
    case_path = output / "case.json"
    case_path.write_text(_json(data) + "\n", encoding="utf-8")
    timeline_path = output / "timeline.csv"
    columns = ("timestamp", "event", "description", "source", "confidence", "finding_id", "timestamp_note")
    with timeline_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(data.get("timeline", []))
    manifest_path = output / "evidence-manifest.json"
    manifest_path.write_text(_json(data.get("evidence", [])) + "\n", encoding="utf-8")
    html_path = output / "report.html"
    html_path.write_text(_html_report(data), encoding="utf-8")
    pdf_path = output / "report.pdf"
    pdf_path.write_bytes(pdf_bytes)
    return [case_path, timeline_path, manifest_path, html_path, pdf_path]
