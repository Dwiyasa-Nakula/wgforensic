# WireGuard forensic research lab

This repository contains **wgforensic**, a Python prototype for examining selected WireGuard artifacts, plus acquisition, validation, and controlled-study tools. The parser organizes findings from Linux filesystems and PCAP/PCAPNG captures, and supports the project's Windows collector format. It does not decrypt WireGuard tunnel traffic or identify a person from an IP address.

## Curated results and inspectable dataset

[`public-data/`](public-data/README.md) contains compact aggregate JSON summaries for:

- the 30 valid Linux network runs, including the original and amended scoring;
- the 15-run Linux post-run disk lifecycle analysis;
- the Windows WireGuard/OpenVPN memory pilots; and
- the Rosenpass-assisted WireGuard pilot.

[`dataset/`](dataset/README.md) contains the path-redacted, inspectable copy of `results/`, key `vm-data/` bundles, and `report/` (with local Windows/WSL host paths and local host identity redacted while IPs, ports, timestamps, public keys, PCAPs, and guest evidence are preserved). Key entry points:

- [Complete artifact guide PDF](dataset/results/complete-artifact-report-20261112/C-report.pdf)
- [Formal Linux study scoring PDF](dataset/results/formal-scoring-v2/report.pdf)
- [Artifact content index (2,439 rows)](dataset/results/complete-artifact-report-20261112/artifact-content-index.csv)
- [Dataset integrity manifest (`SHA256SUMS.txt`)](dataset/SHA256SUMS.txt)

Raw local `results/` and `vm-data/` remain excluded from Git; oversized/restricted artifacts (the two 6.15 GiB Windows RAM cores, rehearsal VDIs, `disk-extract/`, `blind-inputs/` duplicates, and `recovered-secrets-20261030-223841/`) are documented in [`dataset/README.md`](dataset/README.md).

## Tool and study documentation

- [wgforensic file and test inventory](wgforensic/TOOL-INVENTORY.md)
- [Controlled Linux study walkthrough](docs/controlled-linux-study-walkthrough.md)
- [Formal Linux protocol](docs/formal-linux-protocol-v1.md)
- [Evidence rules and claim timing](docs/evidence-rules.md)
- [Live, memory, and post-mortem acquisition](docs/live-and-memory-acquisition.md)
- [Rosenpass pilot procedure](docs/rosenpass-pilot.md)
- [Windows multi-VPN protocol](docs/windows-multi-vpn-protocol.md)

The experimental collection procedures are designed for the stated VirtualBox and Linux lab setup. Review their prerequisites and warnings before running a VM-changing script. The checked-in source does not include the lab's original VM images or private evidence.

## Install and run the parser

Python 3.11 or newer is required. From `wgforensic/`:

```powershell
python -m pip install -e .
python -m wgforensic --help
```

Analyze an extracted filesystem and packet capture:

```powershell
python -m wgforensic analyze --root C:\cases\linux-extract --pcap C:\cases\capture.pcapng --tz +07:00 --case-id case-001 --output C:\cases\case-001-report
```

Analyze a Windows collector bundle:

```powershell
python -m wgforensic analyze-windows --root C:\cases\windows-bundle --pcap C:\cases\outer.pcap --output C:\cases\windows-report
```

Reports include a case JSON, timeline, evidence manifest, HTML, and PDF. The Windows parser verifies manifest-listed file sizes and SHA-256 hashes before parsing. Report regeneration checks imported case and context data for recognizable secret patterns; this is a safeguard, not a guarantee that every secret encoding is detected. See the [tool inventory](wgforensic/TOOL-INVENTORY.md) for each module's scope and known limits.

## Run the synthetic tests

```powershell
Push-Location .\wgforensic
python -m unittest discover -s tests -v
Pop-Location
```

These tests exercise generated fixtures and local behavior. They do not independently validate all acquisition scripts, disk formats, or the external validity of the research results.

