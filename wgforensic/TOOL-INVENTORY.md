# wgforensic tool and code inventory

Reviewed 13 December 2026. This inventory describes the source currently in this repository. The changes below were inspected; the test suite was not run for this review.

## What `wgforensic` is

`wgforensic` is a Python 0.1.0 research prototype for organizing and reporting selected WireGuard evidence. It has three CLI commands:

| Command | Main code | Input and output |
| --- | --- | --- |
| `wgforensic analyze` | `wgforensic/cli.py`, `evidence.py`, `parsers/linux.py`, `pcap.py` | Reads an extracted Linux filesystem or, with optional dependencies, a raw/E01 disk image; it can also read a classic PCAP/PCAPNG. Writes a redacted case JSON, timeline CSV, evidence manifest, HTML, and PDF. |
| `wgforensic analyze-windows` | `wgforensic/cli.py`, `parsers/windows.py`, `pcap.py` | Reads the specific `Collect-WindowsWireGuard.ps1` output layout and an optional PCAP. It reports selected Windows WireGuard service/address/configuration observations and binary-file presence. It does not parse EVTX, the WireGuard binary log ring, or RAM contents. |
| `wgforensic report` | `wgforensic/cli.py`, `report.py`, `pdf_layout.py` | Regenerates report files from an existing case JSON and optional `report-context.json`. It does not reacquire evidence or re-run parsers. |

The tool is not a general VPN detector, memory parser, packet decryptor, or complete disk-forensics suite. It does not identify a person from an IP address. A configuration, a structurally valid handshake packet, a `mac1` candidate match, or a binary file's presence each supports only the corresponding narrow observation.

## Python package files

Paths below are relative to `wgforensic/`.

| File | What it does | Important boundaries |
| --- | --- | --- |
| `wgforensic/__init__.py` | Defines package version `0.1.0`. | Version is manually maintained in source and `pyproject.toml`; keep them synchronized. |
| `wgforensic/__main__.py` | Enables `python -m wgforensic` by calling the CLI entry point. | No analysis logic of its own. |
| `wgforensic/cli.py` | Defines the three commands, validates paths/options, opens evidence, calls parsers, and handles errors. | The generic case constructor starts with `os_profile="linux"`; `analyze-windows` overwrites it. Report regeneration also checks imported case and context data for recognizable unredacted secrets. |
| `wgforensic/evidence.py` | Provides `DirectoryFS` for extracted folders and `TskFS` for optional Sleuth Kit raw/E01 access; records metadata, performs bounded reads, and streams SHA-256 hashes. | Default single-file content read limit is 64 MiB. Compressed journal decompression can expand beyond that limit. The TSK/deleted-entry and E01 paths have limited or no fixture coverage in the local unit tests. |
| `wgforensic/model.py` | Defines findings, evidence items, peers, timeline records, confidence/evidence-level labels, IDs, and case serialization. | The `confirmed/probable/possible` semantics need to be applied consistently by each parser; labels are not an independent validator. |
| `wgforensic/wgcrypto.py` | Validates/decodes WireGuard keys, derives X25519 public keys, calculates `mac1` candidate matches, and redacts known key assignments. | Pure-Python X25519 is explicitly not constant-time and is for offline analysis only. A `mac1` match is not peer authentication. Redaction patterns cover known formats, not arbitrary secret encodings. |
| `wgforensic/parsers/__init__.py` | Package marker for parser modules. | No analysis behavior. |
| `wgforensic/parsers/wgconf.py` | Parses wg-quick `.conf`, NetworkManager keyfiles, and `wg show all dump`; records peers/settings and fingerprints secret values when redacting. | Format recognition is rule-based. Unknown formats/settings may be omitted. Hook commands are completely hidden in redacted output. |
| `wgforensic/parsers/linux.py` | Finds Linux package history/state, configs, systemd persistence, binaries, logs/journals, shell history and selected Rosenpass artifacts. | Uses fixed common filesystem paths and keyword/parser heuristics. An absent targeted path is not proof that the artifact never existed. Deleted-entry recovery is limited to TSK directory/inode access; there is no general unallocated-space carving. |
| `wgforensic/parsers/windows.py` | Parses selected fields from the Windows WireGuard collector's JSON/text files, inventories `.conf.dpapi`, EVTX, memory and `log.bin` presence, and forwards selected diagnostic lines to log parsing. | Before parsing, it checks each listed path, byte size, and SHA-256 against `manifest.json`; malformed or mismatched manifests stop analysis. It does not decode DPAPI, EVTX, RAM, or `log.bin`. |
| `wgforensic/parsers/logs.py` | Converts selected journal/syslog/dmesg/WireGuard diagnostic/ring records into conservative findings and timestamps. | Pattern-driven; logs may be incomplete, retained after the event, altered, or ambiguous. A matching line is not automatically proof of a completed tunnel or user activity. |
| `wgforensic/parsers/journal.py` | Parses the supported subset of systemd journal binary files and exposes entries/fields. | Not a complete replacement for `journalctl`; unsupported/corrupt objects produce warnings or are skipped. Optional compression dependencies are required for some records. |
| `wgforensic/pcap.py` | Parses classic PCAP and PCAPNG UDP over supported Ethernet/raw-IP/Linux cooked link types; recognizes WireGuard handshake/cookie/transport shapes, correlates selected packets, and records packet locators. | Not a full protocol dissector. IPv4 fragments, IPv6 fragment headers, unsupported link types, and traffic outside structural limits are not decoded. Hardcoded 300 s handshake and 600 s sender-index windows affect correlation; these are parser heuristics, not study claim windows. It does not decrypt traffic. |
| `wgforensic/report.py` | Writes deterministic JSON/CSV/HTML outputs and delegates PDF rendering. | It checks case and context data for recognizable unredacted secret values before writing. It formats parser results; it cannot establish that a finding is true. |
| `wgforensic/redaction.py` | Rejects recognizable private-key blocks, WireGuard key assignments, unclassified 32-byte base64 keys, and non-redacted values in sensitive fields. | Conservative pattern checks are not a proof that arbitrary prose or unknown secret encodings contain no sensitive material. |
| `wgforensic/pdf_layout.py` | Renders a dependency-free case PDF with evidence explanations, summaries and limits. | Layout and summary wording are code-defined. The JSON remains the machine-readable record. PDF rendering is not validation of evidence or conclusions. |

## Research and case-specific Python scripts

These scripts are in the project-level `scripts/` directory, outside the installable `wgforensic` package. Several are experiments or one-case validators, not reusable CLI commands.

| File | Purpose | Reuse / hardcoding status |
| --- | --- | --- |
| `scripts/export-ubuntu-pilot.py` | Creates a new redacted Ubuntu triage export and source/export hash manifest. | Reusable across selected source roots, but it's a transformed export, not an image or deleted-file recovery tool. |
| `scripts/inspect_vdi.py`, `scripts/inspect_vdi_chain_metadata.py` | Read VirtualBox VDI geometry, headers, block maps, and parent metadata. | Format/layout-specific; not a general filesystem parser. |
| `scripts/materialize_root_lv.py` | Creates a sparse working view for the observed single-PV, linear-LVM Ubuntu layout. | Explicitly refuses unsupported layouts; use only on a derived working copy. |
| `scripts/inspect_formal_snapshot_disk.py` | Reads a fixed set of Linux artifacts through this study's VDI -> GPT -> LVM -> ext4 chain. | Bound to the project's snapshot format, selected paths, and lifecycle cohort. |
| `scripts/inspect_windows_wireguard_snapshot.py` | Reads selected Windows VPN files through recorded VDI/BitLocker/NTFS views. | Study-specific path and schema handling; not general NTFS recovery. |
| `scripts/analyze-vbox-wg-memory.py` | Finds static WireGuard private-key candidates adjacent to known public keys in an ELF core. | Requires known public-key/ground-truth inputs and assumed Linux kernel structure offsets. It finds static keys, not session keys; adjacent-field assumptions are build-sensitive. |
| `scripts/test_wg_core_decryption.py` | Searches the October Ubuntu core for candidate session keys and validates candidates against captured WireGuard AEAD packets. | Hardcoded October case paths/inputs and sender-index approach; one-case research validator, not general RAM acquisition/parser. Secrets and plaintext are intended to remain in process memory. |
| `scripts/validate_wg_decrypted_content.py` | Checks the October decrypted inner packets, checksums, DNS content, and match to the known lab workload. | Imports fixed core/PCAP/output paths from the preceding script and checks a fixed synthetic workload. It is a case validator, not a general payload decoder. |
| `scripts/verify_windows_pilot_transport.py` | Searches the saved Windows WireGuard core for candidates that authenticate packets from the paired PCAP and validates the synthetic ICMP workload. | Hardcodes one run ID, peer/client addresses and expected ICMP directions. Results apply to that capture/core pair only. |
| `scripts/verify_openvpn_memory_transport.py` | Tests AES-256 schedules recovered from a Windows core against paired OpenVPN PCAP/inner packets with AES-GCM authentication; cross-checks using OpenSSL EVP. | Case-specific endpoint (`192.168.56.105`), 250 ms pairing tolerance and six seed candidates per direction are hardcoded. It is not a general OpenVPN RAM parser or arbitrary-key search utility. |
| `scripts/validate-pcap.py`, `scripts/audit_formal_pcap_independent.py`, `scripts/validate_s2_tshark.py` | Compare parser observations or packet counts with TShark for saved captures. | The S2 validator is tied to a named rehearsal and saved verification; independent TShark checks support structure/counts, not authentication or plaintext interpretation. |
| `scripts/evaluate_linux_formal.py`, `scripts/rescore_linux_network_v2.py`, `scripts/score_formal_disk_lifecycle.py` | Prepare blinded inputs and compute network/disk claim metrics from saved evidence. | Scenario lists, claim units, windows, or cohort sizes are explicitly study-specific. Evaluator truth and peer witnesses must remain outside analyzer inputs. |
| `scripts/build_artifact_inventory.py`, `scripts/build_artifact_content_index.py` | Build path-level and content-summary indexes from project run records. | Project-root and schema-specific; summaries are derived with rule-based descriptions and need human review. |
| `scripts/audit_linux_formal_matrix.py`, `scripts/verify_linux_lifecycle.py`, `scripts/verify_linux_rehearsal.py`, `scripts/finalize_linux_formal_run.py` | Check identity, hashes, scenario actions, manifests, timing qualifications, and formal run completeness. | Validate this study's fixed run IDs, schemas, and expected state transitions; not general-purpose case validators. |
| `scripts/run-ubuntu-netlab.py`, `scripts/run-rosenpass-netlab.py`, `scripts/peer_linux_study_workload.py`, `scripts/send_nonwg_udp.py` | Create controlled synthetic VPN traffic, Rosenpass events, HTTP/DNS witness records, or a negative-control UDP stimulus. | Lab/stimulus generators. Their ground-truth outputs are controlled endpoint assertions, not independent detections and must not be fed to a blind analyzer. |
| `scripts/prepare-rosenpass.py` | Selects and downloads the pinned Rosenpass native release and records its provenance. | Pinned release/architecture by design; published digest agreement is not the same as signature verification. |
| `scripts/render_complete_artifact_report_pdf.py`, `scripts/render_formal_linux_study_pdf.py` | Render this project's explanatory and scoring PDFs from saved indexes/metrics. | Report facts, scenario names and some narrative are hardcoded or schema-bound. They are presentation scripts, not analysis tools; output needs source-to-claim review. |

Other project Python scripts handle acquisition orchestration, clock records, peer workloads, disk validation, or preservation of failed attempts. Their `__doc__` strings state their narrower role. PowerShell and shell scripts perform most VM lifecycle/acquisition steps and are not part of the Python CLI.

## Test files and what their fixed values mean

| Test file | What it exercises | Review note |
| --- | --- | --- |
| `tests/test_workflow.py` | Synthetic end-to-end Linux config/log/PCAP analysis, redaction, Windows bundle parsing, path traversal/symlink/read-size protections, PDF/report regeneration, PCAPNG errors, and deterministic time conversion. | Uses fixed keys, IPs, timestamps, hook markers and packet counts as test fixtures and expected outputs. These are not reported study results. Most filesystem/network inputs are generated in temporary folders. |
| `tests/test_memory_scan.py` | Builds a tiny synthetic ELF core, validates adjacent static-key recovery, core hash checking, omission of key bytes, and malformed-segment rejection. | Expected count `2` and fixture secrets are deliberate synthetic assertions. This does not test session-key recovery or validate an actual acquisition. |
| `tests/test_netlab.py` | Starts a local UDP DNS responder and checks query/answer/event serialization without root or external network access. | It assigns module globals (`INNER_SERVER`, `DNS_PORT`) directly and does not restore them; low-risk today because the module is imported by file path, but `unittest.mock.patch` would isolate it better. The server uses a 3-second readiness timeout. |
| `tests/test_rosenpass_pilot.py` | Tests native release-asset selection and the in-memory hybrid/PSK acceptance gate under missing/stale/partial inputs. | Uses fixture names, keys and mocked endpoint reads. It does not execute Rosenpass or validate the saved pilot artifacts. |
| `../tests/test_formal_peer_workload_ids.py` | Tests the controlled peer workload ID/path naming logic. | Study-specific fixture test outside the installable package, not a VPN forensic parser test. |

Hardcoded expected values in a unit test are normally appropriate when they are independently known fixture outputs. A problem arises if a research result is baked into production code and the program prints that value without deriving it from the input. The package's tests assert expected values against synthetic inputs; the one-run memory validators and PDF renderers do contain run-specific constants and must be described as such.

## Review findings and remediation status

| Priority | Finding | Inspection risk / suggested disposition |
| --- | --- | --- |
| Fixed in source | `parsers/windows.py` previously read `/manifest.json` but did not compare its listed size/hash values with the collected files. | It now streams each listed file through SHA-256, compares size and digest, rejects malformed/duplicate/traversal entries, and stops before parsing on manifest integrity failure. This checks consistency with the supplied manifest; it does not authenticate who created the manifest. |
| Fixed in source | `cli.regenerate()` previously trusted only the `redacted: true` claim and did not scan case/context JSON for secrets. | Both the `report` command and shared report writer now scan imported JSON for recognizable private-key/key-material and credential patterns, including sensitive field names and free-text key assignments. This is a conservative safeguard, not a complete DLP engine. |
| Medium | Several case validators contain fixed run IDs, paths, peer addresses, workload bytes, packet/time windows, or assumed memory layouts. | These do not invalidate a correctly scoped one-case result, but could fail an inspection if presented as generic `wgforensic` capabilities. Label the files as case-specific and parameterize them before reuse. |
| Fixed in source | `scripts/render_complete_artifact_report_pdf.py` previously embedded Windows pilot counts and narrative (including 62/62, 0/113, and 31/31) as literal table strings. | The renderer now derives packet totals, authenticated frames, keepalives, and inner matches from saved validation JSON and checks count consistency before writing. The PDF still needs regeneration after validation records change. |
| Medium | PCAP handshake/session correlation uses fixed 300-second and 600-second windows. | Record these parser windows in user-facing help/report metadata and test boundary cases. They are not equivalent to the evidence-rules claim windows used by the study scoring. |
| Medium | The Linux `gzip.decompress` path has no decompressed-size cap. | A small compressed evidence file may expand dramatically and exhaust memory. Use bounded streaming decompression before presenting the parser for hostile evidence. |
| Medium | Optional raw/E01 `TskFS` support has little coverage compared with the directory/PCAP workflow. | README already says this path is not validated against the lab images; keep it experimental until representative images and corrupt-image cases are checked. |
| Low | `test_netlab.py` leaves two imported module globals mutated after its test. | Isolate the override with `patch.object`/context managers so adding other tests cannot depend on order. |
| Low | Package version appears in both `wgforensic/__init__.py` and `pyproject.toml`. | Add a consistency check or use a single version source to prevent release metadata drift. |

This review did not execute the tests or run the parser against evidence. The fixed items are source changes that still need their regression tests run in the project environment. Before release, exercise raw/E01 images and record dependency/tool versions in a reproducible environment.

## Running the existing unit suite

From this directory (`wgforensic/`):

```powershell
python -m unittest discover -s tests -v
```

This is the local synthetic unit suite. It does not validate every acquisition script, all disk formats, or the external validity of the reported laboratory findings.
