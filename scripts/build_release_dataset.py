"""Build a GitHub- and Zenodo-ready staged copy of the inspectable evidence.

Creates dataset/ (leaving original results/ and vm-data/ untouched so
local provenance hashes stay intact). Redacts ONLY absolute local Windows/WSL
host paths and local host identity (<HOST>/<USER>). All IP addresses, ports,
timestamps, public keys, PCAPs, and guest artifacts (e.g. C:\\Users\\vboxuser)
are preserved as evidence.

Usage:
    python scripts/build_release_dataset.py
    python scripts/build_release_dataset.py --zip-dir release-dataset-zenodo
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dataset"

sys.path.insert(0, str(ROOT / "wgforensic"))
from wgforensic.pdf_layout import render_case_pdf  # noqa: E402

# ----------------------------------------------------------------- Scope rules

SKIP_RESULTS_DIRS = (
    Path("results/formal-scoring-v1/blind-inputs"),
    Path("results/lifecycle-rehearsal"),
)
GZIP_RESULTS_FILES = {
    Path("results/ubuntu-offline-disk-20261030-155319/filesystem-listing.txt"),
}

SKIP_VMDATA_DIRS = (
    Path("vm-data/recovered-secrets-20261030-223841"),
    Path("vm-data/disk-extract"),
    Path("vm-data/vmcore-20261029-190038"),
    Path("vm-data/wg-live-20261029-192401"),
    Path("vm-data/wg-live-20261029-192430"),
    Path("vm-data/wg-live-20261030-222708"),
)
SKIP_VMDATA_PREFIXES = (
    "wg-live-rehearsal-",
    "wg-pilot-rehearsal-",
)
SKIP_EXTENSIONS = {".vdi", ".elf", ".7z"}

SKIP_DOCS_NAMES = {
    "linux-evidence-archive.json",
    "vm-pilot-handoff.md",
}

LEGACY_PDF_CASES = (
    "ubuntu-netlab-20261027-000106",
    "ubuntu-netlab-partial-20261026-235754",
    "ubuntu-offline-disk-20261026-171338",
    "ubuntu-pilot-20261026-234448",
)

BINARY_EXTS = {
    ".pcap", ".pcapng", ".bin", ".evtx", ".dpapi", ".public", ".gz", ".pdf",
    ".png", ".jpg", ".jpeg", ".zip", ".7z", ".tar", ".xz", ".zst", ".exe",
    ".dll", ".sys", ".vdi", ".elf", ".core", ".dmp", ".mem", ".img",
}
TEXT_EXTS = {
    ".json", ".csv", ".md", ".txt", ".html", ".log", ".tsv", ".jsonl",
    ".conf", ".sha256", ".cfg", ".xml", ".yaml", ".yml", ".ini", ".py",
    ".ps1", ".sh", ".toml",
}

# ------------------------------------------------------------- Redaction rules

SEP = r"(?:\\\\|\\|/)"
PREFIX = rf"(?:\\\\\\\\\?\\\\|\\\\\?\\)?(?:[A-Za-z]:|/mnt/[a-z]){SEP}Users{SEP}dwiyasa"


def _make_replacer(token: str):
    def _replace(match: re.Match[str]) -> str:
        text = match.group(0)
        if text.endswith(("\\", "/")):
            return f"{token}/"
        return token
    return _replace


REDACTION_RULES: list[tuple[re.Pattern[str], object]] = [
    (
        re.compile(
            PREFIX
            + rf"{SEP}Documents{SEP}Assignment{SEP}ITS{SEP}ASSIGNMENT"
            + rf"{SEP}SMT 1{SEP}Topik dalam Forensik Digital{SEP}?",
            re.IGNORECASE,
        ),
        _make_replacer("<WORKSPACE>"),
    ),
    (
        re.compile(PREFIX + rf"{SEP}VirtualBox VMs{SEP}?", re.IGNORECASE),
        _make_replacer("<VBOX_VMS>"),
    ),
    (
        re.compile(PREFIX + rf"{SEP}Downloads{SEP}?", re.IGNORECASE),
        _make_replacer("<DOWNLOADS>"),
    ),
    (
        re.compile(PREFIX + rf"{SEP}AppData{SEP}Local{SEP}Temp{SEP}?", re.IGNORECASE),
        _make_replacer("<LOCAL_TEMP>"),
    ),
    (
        re.compile(PREFIX, re.IGNORECASE),
        "<USER_HOME>",
    ),
    (
        re.compile(r"LAPTOP-A5EK3QPE(?:\\\\|\\|/)dwiyasa", re.IGNORECASE),
        "<HOST>/<USER>",
    ),
    (
        re.compile(r"\bLAPTOP-A5EK3QPE\b", re.IGNORECASE),
        "<HOST>",
    ),
    (
        re.compile(r"\bdwiyasa\b", re.IGNORECASE),
        "<USER>",
    ),
]

LEAK_CHECK_RE = re.compile(r"dwiyasa|laptop-a5ek3qpe", re.IGNORECASE)
LEAK_CHECK_BYTES_RE = re.compile(rb"dwiyasa|laptop-a5ek3qpe", re.IGNORECASE)


def redact_text(content: str) -> tuple[str, int]:
    total = 0
    for pattern, repl in REDACTION_RULES:
        content, count = pattern.subn(repl, content)
        total += count
    return content, total


def is_under(rel: Path, parents: tuple[Path, ...]) -> bool:
    for parent in parents:
        if rel == parent or parent in rel.parents:
            return True
    return False


def is_probably_text(path: Path) -> bool:
    ext = path.suffix.lower()
    if ext in BINARY_EXTS:
        return False
    if ext in TEXT_EXTS:
        return True
    # Extensionless or unusual suffix: sniff for NUL bytes.
    data = path.read_bytes()
    if not data:
        return False
    return b"\x00" not in data[:4096]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ------------------------------------------------------------------ Copy stage

def copy_and_stage() -> dict[str, int]:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True, exist_ok=True)

    stats = {
        "copied": 0,
        "gzipped": 0,
        "redacted_files": 0,
        "redaction_hits": 0,
        "skipped_large_ext": 0,
    }

    def copy_file(src: Path, rel: Path) -> None:
        if src.suffix.lower() in SKIP_EXTENSIONS:
            stats["skipped_large_ext"] += 1
            return
        if rel in GZIP_RESULTS_FILES:
            dst = OUT / (str(rel) + ".gz")
            dst.parent.mkdir(parents=True, exist_ok=True)
            with src.open("rb") as fin, gzip.open(dst, "wb", compresslevel=6) as fout:
                shutil.copyfileobj(fin, fout, length=1024 * 1024)
            stats["gzipped"] += 1
            return
        dst = OUT / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        stats["copied"] += 1

    # 1. results/
    results_root = ROOT / "results"
    for src in sorted(results_root.rglob("*")):
        if not src.is_file():
            continue
        rel = src.relative_to(ROOT)
        if is_under(rel, SKIP_RESULTS_DIRS):
            continue
        copy_file(src, rel)

    # 2. vm-data/
    vmdata_root = ROOT / "vm-data"
    for src in sorted(vmdata_root.rglob("*")):
        if not src.is_file():
            continue
        rel = src.relative_to(ROOT)
        if is_under(rel, SKIP_VMDATA_DIRS):
            continue
        if len(rel.parts) >= 2 and rel.parts[1].startswith(SKIP_VMDATA_PREFIXES):
            continue
        copy_file(src, rel)

    # 3. report/ (docs/ and public-data/ are already tracked at the repo root)
    report_dir = ROOT / "report"
    if report_dir.exists():
        for src in sorted(report_dir.rglob("*")):
            if not src.is_file():
                continue
            copy_file(src, src.relative_to(ROOT))

    # Override root .gitignore wildcards (*.pcap, *.log, *.conf.dpapi, *.vbox)
    # so every sanitized evidence file inside dataset/ is tracked by Git.
    (OUT / ".gitignore").write_text("!*\n", encoding="utf-8")

    return stats


# --------------------------------------------------------------- Redact stage

def read_text_auto(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16"), "utf-16"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8"
    return raw.decode("utf-8", errors="replace"), "utf-8"


def apply_redactions(stats: dict[str, int]) -> None:
    for path in sorted(OUT.rglob("*")):
        if not path.is_file() or not is_probably_text(path):
            continue
        text, encoding = read_text_auto(path)
        new_text, hits = redact_text(text)
        if hits > 0:
            path.write_text(new_text, encoding=encoding, newline="")
            stats["redacted_files"] += 1
            stats["redaction_hits"] += hits


def rerender_legacy_pdfs() -> list[str]:
    rendered: list[str] = []
    for case_name in LEGACY_PDF_CASES:
        case_dir = OUT / "results" / case_name
        case_json = case_dir / "case.json"
        if not case_json.is_file():
            continue
        data = json.loads(case_json.read_text(encoding="utf-8-sig"))
        ctx_path = case_dir / "report-context.json"
        context = json.loads(ctx_path.read_text(encoding="utf-8-sig")) if ctx_path.is_file() else None
        pdf_bytes = render_case_pdf(data, context)
        (case_dir / "report.pdf").write_bytes(pdf_bytes)
        rendered.append(case_name)
    return rendered


# ------------------------------------------------------------ README & hashes

def write_readme(stats: dict[str, int], rerendered: list[str]) -> None:
    readme = f"""# WireGuard & Multi-VPN Forensic Evidence Dataset (Inspectable Copy)

This directory is a sanitized, inspectable copy of the study's `results/`,
key `vm-data/` bundles, and `report/`. Documentation and compact aggregate
summaries remain at the repository root in [`../docs/`](../docs/) and
[`../public-data/`](../public-data/). Original local `results/` and `vm-data/`
directories were **not** modified so local provenance hashes remain intact.

## Start here (key inspectable files)

- **Artifact guide PDF**: [`results/complete-artifact-report-20261112/C-report.pdf`](results/complete-artifact-report-20261112/C-report.pdf)
- **Formal Linux scoring PDF**: [`results/formal-scoring-v2/report.pdf`](results/formal-scoring-v2/report.pdf)
- **Full artifact content index (2,439 rows)**: [`results/complete-artifact-report-20261112/artifact-content-index.csv`](results/complete-artifact-report-20261112/artifact-content-index.csv)
- **Artifact path register (2,439 rows)**: [`results/complete-artifact-report-20261112/artifact-paths.csv`](results/complete-artifact-report-20261112/artifact-paths.csv)
- **Formal run register (30 valid + 4 excluded)**: [`results/run-register.csv`](results/run-register.csv)
- **Narrative reports**: `report/complete-artifact-findings-20261112.md`, `report/formal-linux-scoring-results-20261111.md`, `report/publication-readiness-20261129.md`
- **Windows & Rosenpass pilot notes**:
  - `results/windows-wireguard-pilot-01/run-notes.md`
  - `results/windows-wireguard-memory-20261126-011914/run-notes.md`
  - `results/windows-openvpn-pilot-01/run-notes.md`
  - `results/windows-openvpn-pilot-01-memory/run-notes.md`
  - `results/windows-tailscale-pilot-01/run-notes.md`
  - `results/windows-wireguard-dpapi-pilot-01/run-notes.md`
  - `results/rosenpass-20261103-234948/pilot-findings.md`
- **Integrity manifest for this dataset copy**: [`SHA256SUMS.txt`](SHA256SUMS.txt)

## What was redacted vs. preserved

To protect the author's local workstation identity **without** altering forensic evidence:

- **Redacted** ({stats['redaction_hits']} occurrences across {stats['redacted_files']} text files; legacy PDFs re-rendered: {len(rerendered)}):
  - Local Windows/WSL workspace paths -> `<WORKSPACE>/`
  - External VirtualBox VM directory -> `<VBOX_VMS>/`
  - External Downloads directory -> `<DOWNLOADS>/`
  - Local Windows Temp directory -> `<LOCAL_TEMP>/`
  - Any other local host home path -> `<USER_HOME>`
  - Local Windows hostname and username -> `<HOST>`, `<USER>`
- **Preserved intact as evidence**:
  - All IP addresses, ports, timestamps, packet captures (`.pcap`/`.pcapng`), public keys, hashes, and Windows/Linux guest paths (including disposable guest account paths such as `C:\\Users\\vboxuser\\...`, `C:\\ProgramData\\...`, and `/etc/wireguard/...`).
  - `results/windows-wireguard-dpapi-pilot-01/wg-winpilot-dpapi-01.conf.dpapi` (478-byte DPAPI ciphertext from the disposable lab VM).
  - `results/windows-wireguard-memory-20261126-011914/windows-decrypted-plaintext.{{json,md}}` (controlled synthetic lab ICMP ping workload).

> **Note on SHA-256 hashes:** Acquisition manifests and `verification.json` files inside
> `results/` and `vm-data/` preserve the original SHA-256 digests computed before local
> path/hostname redaction. Text files whose paths were redacted will therefore differ from
> their pre-redaction digests; use `SHA256SUMS.txt` at the root of this folder to verify
> integrity of the published dataset copy. Binary evidence files (PCAPs, EVTX logs, DPAPI
> blob, public keys, workloads) are byte-identical to the originals.

## Excluded oversized or restricted items

- `vm-data/recovered-secrets-20261030-223841/` — restricted effective static private keys (excluded per `../docs/evidence-rules.md`).
- `vm-data/windows-wireguard-memory-20261126-011914/windows-vmcore.elf` (6.15 GiB) and `.elf.7z` (1.92 GiB) — host-side `manifest.json` retained; full core is too large for GitHub.
- `vm-data/windows-openvpn-pilot-01-memory/windows-vmcore.elf` (6.15 GiB) — host-side `manifest.json` retained; full core is too large for GitHub.
- `results/formal-scoring-v1/blind-inputs/` (243 MB) — duplicate copies of `outer.pcap` and `wg-pilot-linux-*` already present in `results/lifecycle-study/` and `vm-data/wg-pilot-linux-*`. `analysis/` and `evaluator/` are retained.
- `results/lifecycle-rehearsal/` (390 MB) and `vm-data/wg-*-rehearsal-*/` — pre-study rehearsals (including `.vdi` disk layers).
- `vm-data/disk-extract/` (447 MB) — raw extracted October Ubuntu filesystem files.
- Empty legacy folders (`vm-data/vmcore-20261029-190038`, `vm-data/wg-live-20261029-*`, `vm-data/wg-live-20261030-222708`).
- `results/ubuntu-offline-disk-20261030-155319/filesystem-listing.txt` (226 MB raw) is included gzip-compressed as `filesystem-listing.txt.gz` so every file stays well under GitHub's 100 MB limit.

## Evaluator-only separation

Per [`../docs/evidence-rules.md`](../docs/evidence-rules.md), `ground-truth-manifest.json`,
`wg-peer-*`, and `lifecycle-action.json` are evaluator/witness records kept separate from
analyzer inputs. Review [`../public-data/README.md`](../public-data/README.md) and
`report/publication-readiness-20261129.md` for scope and interpretation limits.
"""
    (OUT / "README.md").write_text(readme, encoding="utf-8")


def write_checksums() -> int:
    entries: list[str] = []
    for path in sorted(OUT.rglob("*"), key=lambda p: p.relative_to(OUT).as_posix()):
        if not path.is_file() or path.name in ("SHA256SUMS.txt", ".gitignore"):
            continue
        rel_posix = path.relative_to(OUT).as_posix()
        entries.append(f"{sha256_file(path)}  {rel_posix}")
    (OUT / "SHA256SUMS.txt").write_text("\n".join(entries) + "\n", encoding="utf-8")
    return len(entries)


# --------------------------------------------------------------- Verification

def verify_release() -> dict:
    json_errors: list[tuple[str, str]] = []
    leaks: list[str] = []
    forbidden: list[str] = []
    oversized: list[tuple[str, int]] = []
    sizes: list[tuple[int, str]] = []
    total_bytes = 0
    file_count = 0

    for path in sorted(OUT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(OUT).as_posix()
        sz = path.stat().st_size
        file_count += 1
        total_bytes += sz
        sizes.append((sz, rel))

        if sz > 50 * 1024 * 1024:
            oversized.append((rel, sz))
        if path.suffix.lower() in SKIP_EXTENSIONS or path.name == "wireguard-static-private-keys.json":
            forbidden.append(rel)

        if path.suffix.lower() == ".json":
            try:
                txt, _ = read_text_auto(path)
                json.loads(txt)
            except Exception as exc:
                json_errors.append((rel, str(exc)))

        if path.suffix.lower() == ".pdf":
            if LEAK_CHECK_BYTES_RE.search(path.read_bytes()):
                leaks.append(rel)
        elif is_probably_text(path):
            txt, _ = read_text_auto(path)
            if LEAK_CHECK_RE.search(txt):
                leaks.append(rel)

    if json_errors:
        raise RuntimeError(f"Broken JSON after redaction ({len(json_errors)}): {json_errors[:5]}")
    if leaks:
        raise RuntimeError(f"Redaction leaks detected ({len(leaks)}): {leaks[:10]}")
    if forbidden:
        raise RuntimeError(f"Forbidden files found: {forbidden}")
    if oversized:
        raise RuntimeError(f"Files > 50 MB found: {oversized}")

    # Estimate total compressed ZIP size without writing to disk.
    compressed_bytes = 0
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(OUT.rglob("*")):
            if path.is_file():
                zf.write(path, arcname=path.relative_to(OUT).as_posix())
    compressed_bytes = buf.tell()

    return {
        "file_count": file_count,
        "total_bytes": total_bytes,
        "compressed_zip_bytes": compressed_bytes,
        "largest": sorted(sizes, reverse=True)[:5],
    }


def build_zenodo_zips(zip_dir: Path) -> None:
    if zip_dir.exists():
        shutil.rmtree(zip_dir)
    zip_dir.mkdir(parents=True, exist_ok=True)

    # Copy top-level browseable files loose for Zenodo web preview.
    loose_sources = [
        (OUT / "README.md", "README.md"),
        (OUT / "SHA256SUMS.txt", "SHA256SUMS.txt"),
        (OUT / "results/complete-artifact-report-20261112/C-report.pdf", "complete-artifact-report-20261112.pdf"),
        (OUT / "results/formal-scoring-v2/report.pdf", "formal-linux-study-report.pdf"),
        (OUT / "results/complete-artifact-report-20261112/artifact-content-index.csv", "artifact-content-index.csv"),
        (OUT / "results/run-register.csv", "run-register.csv"),
    ]
    for src, dst_name in loose_sources:
        if src.is_file():
            shutil.copy2(src, zip_dir / dst_name)

    def write_zip(name: str, paths: list[Path]) -> None:
        target = zip_dir / name
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for p in sorted(set(paths)):
                if p.is_file():
                    zf.write(p, arcname=p.relative_to(OUT).as_posix())
        print(f"ZIP: {target} ({target.stat().st_size / (1024**2):.2f} MB)")

    def under_any(prefixes: tuple[str, ...]) -> list[Path]:
        matched: list[Path] = []
        for p in OUT.rglob("*"):
            if not p.is_file():
                continue
            rel = p.relative_to(OUT).as_posix()
            if any(rel == pre or rel.startswith(pre + "/") for pre in prefixes):
                matched.append(p)
        return matched

    write_zip("01-docs-reports-and-public-data.zip", under_any(("docs", "report", "public-data")))
    write_zip(
        "02-formal-linux-results-and-scoring.zip",
        under_any((
            "results/lifecycle-study",
            "results/formal-scoring-v1",
            "results/formal-scoring-v2",
            "results/formal-scoring",
            "results/formal-independent-pcap-audit",
            "results/formal-disk-analysis-v1",
            "results/formal-preflight",
            "results/complete-artifact-report-20261112",
            "results/run-register.csv",
        )),
    )
    vm_formal = [
        p for p in (OUT / "vm-data").rglob("*")
        if p.is_file() and p.relative_to(OUT).parts[1].startswith(("wg-live-linux-", "wg-pilot-linux-"))
    ]
    write_zip("03-formal-linux-vm-bundles.zip", vm_formal)
    linux_pilots = [
        p for p in OUT.rglob("*")
        if p.is_file() and p.relative_to(OUT).as_posix().startswith((
            "results/ubuntu-", "results/memory-analysis-", "results/rosenpass-",
            "results/native-validation-", "results/independent-",
            "vm-data/wg-live-20261030-", "vm-data/wg-netlab-", "vm-data/wg-pilot-20261026-",
            "vm-data/wg-rosenpass-", "vm-data/vmcore-", "vm-data/disk-images",
            "vm-data/preserved", "vm-data/analysis-clones",
        ))
    ]
    write_zip("04-linux-pilots-october-and-rosenpass.zip", linux_pilots)
    win_pilots = [
        p for p in OUT.rglob("*")
        if p.is_file() and p.relative_to(OUT).as_posix().startswith((
            "results/windows-", "vm-data/windows-",
        ))
    ]
    write_zip("05-windows-vpn-pilots-evidence.zip", win_pilots)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip-dir", type=Path, default=None,
                        help="Optional output directory for modular Zenodo ZIP archives.")
    args = parser.parse_args()

    stats = copy_and_stage()
    apply_redactions(stats)
    rerendered = rerender_legacy_pdfs()
    write_readme(stats, rerendered)
    checksum_count = write_checksums()
    report = verify_release()

    print("=== Release dataset build complete ===")
    print(f"Output directory : {OUT}")
    print(f"Copied files     : {stats['copied']} (gzipped: {stats['gzipped']}, skipped .vdi/.elf/.7z: {stats['skipped_large_ext']})")
    print(f"Redacted files   : {stats['redacted_files']} ({stats['redaction_hits']} replacements)")
    print(f"Re-rendered PDFs : {len(rerendered)} -> {', '.join(rerendered)}")
    print(f"Checksums written: {checksum_count}")
    print(f"Total files      : {report['file_count']}")
    print(f"Uncompressed size: {report['total_bytes'] / (1024**2):.2f} MB ({report['total_bytes']:,} B)")
    print(f"ZIP est. size    : {report['compressed_zip_bytes'] / (1024**2):.2f} MB")
    print("Largest 5 files:")
    for sz, rel in report["largest"]:
        print(f"  {sz / (1024**2):7.2f} MB  {rel}")
    print("Checks passed    : 0 JSON errors, 0 host/path leaks (text + PDFs), 0 forbidden files, max file <= 50 MB")

    if args.zip_dir:
        zip_dir = args.zip_dir if args.zip_dir.is_absolute() else ROOT / args.zip_dir
        build_zenodo_zips(zip_dir)


if __name__ == "__main__":
    main()
