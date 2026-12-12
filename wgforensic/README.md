# wgforensic

Prototype WireGuard VPN artifact analysis for the research in [plan.md](../plan.md). The current implementation analyzes an extracted Linux filesystem or supported disk image and a classic PCAP or PCAPNG capture. It records source paths, hashes, timestamps, and packet locators. It does not decrypt tunnel contents or identify a user from an endpoint.

Python 3.11 or newer is required. Standard directory and capture analysis uses only the standard library. For raw images, install the optional `disk` extra (`pytsk3`); E01 additionally needs the `e01` extra. For compressed binary journals, install `journal` for LZ4 and ZSTD support. Optional image and compression support has not yet been validated against the study's lab images.

From this folder:

```powershell
python -m wgforensic analyze --root C:\cases\linux-extract --pcap C:\cases\capture.pcapng --tz +07:00 --case-id test-001 --output C:\cases\test-001-report
```

Use `--image` in place of `--root` for a raw disk image; `--offset` or `--partition` selects a filesystem if automatic detection is unsuitable. Disk-only and PCAP-only analysis are also supported. The output directory must be outside an extracted evidence directory. The command creates `case.json`, `timeline.csv`, `evidence-manifest.json`, `report.html`, and `report.pdf`.

For a transformed or synthetic folder, set `--evidence-note` to record its origin and limits in the case manifest. For example, the network lab's `evidence/` folder contains a generated public-key configuration; it is not a disk extraction from the VM.

The [Ubuntu offline VDI pilot](../results/ubuntu-offline-disk-20261026-171338/pilot-findings.md) used `scripts/Acquire-UbuntuDisk.ps1` to make a hash-verified offline copy, `scripts/inspect_vdi.py` to inspect GPT/LVM geometry, and `scripts/materialize_root_lv.py` to create a sparse ext4 working view. Selected files were extracted with 7-Zip and passed to `--root`. `--image` does not directly decode this VirtualBox VDI/LVM layout, and the 7-Zip ext4 header warning remains an independent-validation gate.

Linux live collection and optional AVML memory capture are provided by `scripts/Collect-LinuxLive.sh` and `scripts/Get-UbuntuLive.ps1`. Windows live collection and optional WinPmem memory capture use `scripts/Collect-WindowsWireGuard.ps1`. See [live and memory acquisition](../docs/live-and-memory-acquisition.md) for commands, permissions, and source-IP interpretation. A [matched Ubuntu pilot](../results/ubuntu-active-20261030-223825/pilot-findings.md) now has verified namespace runtime state, PCAP, and a host-acquired VirtualBox ELF memory core. The CLI analyzes the synthetic config and PCAP; live-state correlation is documented separately, and no RAM parser has examined the core. AVML and WinPmem are not bundled.

Analyze a Windows collector bundle, or selected files from an extracted Windows filesystem, with:

```powershell
python -m wgforensic analyze-windows --root C:\cases\windows-extract --pcap C:\cases\outer.pcap --output C:\cases\windows-report
```

This reports encrypted configuration presence, service state, host interface addresses, selected diagnostic lines, and outer packet source/destination IPs. It inventories EVTX and RAM files without decoding them. A host's LAN IP and the outer IP observed after NAT are different evidence fields.

To recreate the exports from an existing redacted case:

```powershell
python -m wgforensic report --case C:\cases\test-001-report\case.json
```

Reports redact configuration private and preshared keys by default. A structurally valid WireGuard packet or a matching `mac1` is a limited observation; consult [the evidence rules](../docs/evidence-rules.md) before drawing a handshake or user-activity conclusion. The study dataset and independent evaluation are still required before using research metrics as results.

To verify the synthetic fixtures, run `python -m unittest discover -s tests -v` from this folder. For an Ubuntu VM that cannot be reached directly from this session, [the pilot exporter](../scripts/export-ubuntu-pilot.py) creates a redacted triage bundle in a new folder. Run it on the VM with `python3 export-ubuntu-pilot.py /path/to/new/pilot-folder`, using `sudo` if necessary to read WireGuard configuration and journal files. Copy the bundle's `evidence/` directory and manifest to the workstation, then analyze the `evidence/` directory with `--root`. This export changes the copied configuration for redaction; keep it separate from original forensic images.

See [TOOL-INVENTORY.md](TOOL-INVENTORY.md) for a file-by-file module and test catalog, the connected case-specific Python analyzers, their hardcoded inputs, and a static-inspection checklist. Windows bundle analysis now verifies manifest-listed sizes and SHA-256 hashes before parsing. Report regeneration also checks case JSON and optional report context for recognizable unredacted secrets; this is a conservative safeguard, not a guarantee against every possible secret encoding.
