# WireGuard & Multi-VPN Forensic Evidence Dataset (Inspectable Copy)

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

- **Redacted** (13574 occurrences across 713 text files; legacy PDFs re-rendered: 4):
  - Local Windows/WSL workspace paths -> `<WORKSPACE>/`
  - External VirtualBox VM directory -> `<VBOX_VMS>/`
  - External Downloads directory -> `<DOWNLOADS>/`
  - Local Windows Temp directory -> `<LOCAL_TEMP>/`
  - Any other local host home path -> `<USER_HOME>`
  - Local Windows hostname and username -> `<HOST>`, `<USER>`
- **Preserved intact as evidence**:
  - All IP addresses, ports, timestamps, packet captures (`.pcap`/`.pcapng`), public keys, hashes, and Windows/Linux guest paths (including disposable guest account paths such as `C:\Users\vboxuser\...`, `C:\ProgramData\...`, and `/etc/wireguard/...`).
  - `results/windows-wireguard-dpapi-pilot-01/wg-winpilot-dpapi-01.conf.dpapi` (478-byte DPAPI ciphertext from the disposable lab VM).
  - `results/windows-wireguard-memory-20261126-011914/windows-decrypted-plaintext.{json,md}` (controlled synthetic lab ICMP ping workload).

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
