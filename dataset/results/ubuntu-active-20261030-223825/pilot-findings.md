# Matched Ubuntu network, live-state, and memory pilot

This development pilot links a completed synthetic WireGuard network run to namespace-aware live acquisition and a VirtualBox guest-memory checkpoint. It remains outside the planned 30-run lifecycle matrix and does not measure persistence. Later memory work recovered the effective static private keys of both lab peers and, in a separate test, two session-key fields that authenticated 15 first-session transport packets. The [12 November supplement](../memory-analysis-20261030-223841/findings.md) and [complete artifact report](../../report/complete-artifact-findings-20261112.md) document the latter result.

## Evidence and integrity

- [Network bundle](../../vm-data/wg-netlab-20261030-223825): completed run `cb2ac5d7`, a 6,760-byte PCAP, public-key-only synthetic configuration, HTTP workload, DNS log, and ground truth.
- [Live bundle](../../vm-data/wg-live-20261030-223905): 56 files, including both pilot namespaces. All source-manifest sizes and SHA-256 hashes match the copied files.
- [Memory manifest](../../vm-data/vmcore-20261030-223841/manifest.json): a 4,317,911,596-byte ELF VM core from a running guest with 4,096 MiB RAM. ELF magic, size, and SHA-256 were checked locally. SHA-256: `3d551e77a73d2e6473c900160d7e8ce2a40d999c8b5d3ea3cf2c7687487af362`.
- The PCAP SHA-256 matches ground truth: `0669763afa6cce06a5cf86bdab0dadd2a4b1100a31f35aef3f89ccc92e537329`. The 1,024-byte workload also matches its recorded SHA-256.
- [verification.json](verification.json) records **59 successful file checks** (56 live files, PCAP, workload, and core) and the recorded acquisition-window comparisons. The synthetic config and DNS log have no independently acquired source hash in ground truth.
- Live transfer used `chown` to grant the SSH user access; its [transfer record](../../vm-data/wg-live-20261030-223905/transfer.json) documents changed source ownership/ctime. File contents and modification times were preserved.

## Timeline

All times below are UTC on 30 October 2026. In Jakarta, add seven hours.

| Observation | Recorded time |
| --- | --- |
| First initiation / response in PCAP | `15:38:33.941881` / `15:38:33.942759` |
| Both endpoints initially confirm handshake | `15:38:33.968993` |
| HTTP transfer completed / DNS response received, per ground truth | `15:38:34.358442` / `15:38:34.484182` |
| Pilot memory window opened | `15:38:34.714395` |
| Host-side VM core acquisition | `15:38:42.0248237` to `15:38:56.5532356` |
| Second initiation / response in PCAP | `15:38:58.661843` / `15:38:58.667517` |
| Latest handshake reported by both live endpoints | `15:38:58` (whole-second resolution) |
| Guest-side live acquisition | `15:39:13` to `15:39:14` |
| Pilot window closed | `15:43:34.715150` |

The recorded core and live intervals fall inside the pilot hold window. The host/guest clock offset was not independently measured, so these comparisons assume their UTC clocks agree. The core finished about two seconds before the second handshake; the live acquisition records that later handshake. They concern the same pilot topology, but this does not establish identical session-key state across checkpoints.

## IP addresses and peer state

| Role | Client | Server |
| --- | --- | --- |
| Namespace | `wf-c-cb2ac5d7` | `wf-s-cb2ac5d7` |
| WireGuard interface | `wg0` | `wg0` |
| Tunnel IP | `10.239.0.1` | `10.239.0.2` |
| Outer IP and UDP port | `172.31.254.1:51821` | `172.31.254.2:51820` |
| Public key | `iMeMrJK7nS7cWbo+mjri9qAekkVjqYnJqTKd64CGqVE=` | `YE7xHykZWrEuPyiMUfgFnjoA7jJqX4KgFjQZG2rw+l0=` |
| Live received / sent bytes | `2080 / 1104` | `1104 / 2080` |

The live keys match ground truth and the synthetic configuration. Each endpoint reports the other endpoint's expected outer IP/port. The transfer counters are reciprocal across endpoints, and the latest-handshake times agree with the second PCAP exchange at whole-second resolution. Ground truth's earlier transfer counters (`1900 / 980` at the client) were sampled before the hold window, so their difference from the later live counters is expected.

The VM host adapters remain `192.168.1.34` on `enp0s3` and `10.0.3.15` on `enp0s8`. For this isolated pilot, the **packet-observed source addresses** are `172.31.254.1` and `172.31.254.2`, depending on direction. The VM LAN address is distinct from the namespace underlay address and tunnel address. This experiment does not measure an Internet-facing public address beyond NAT.

## PCAP and workload results

The [automated case](case.json) and [PDF report](report.pdf) contain 10 findings, two initiation/response correlations, and no parser warnings. There are **two initiations, two responses, three keepalives, and 13 encrypted transport packets**. All four handshake packets match their candidate recipient public keys through `mac1`. Matching `mac1` alone does not authenticate a sender; endpoint runtime state supplies separate supporting evidence here.

Ground truth records successful HTTP transfer of 1,024 bytes and a DNS response for `pilot.test` returning `10.239.0.2`. The DNS event log records a query from tunnel address `10.239.0.1`. These were the original endpoint-based workload statements; the later [memory-linked decryption](../memory-analysis-20261030-223841/decrypted-validation.json) independently found the exact workload bytes and DNS answer in authenticated first-session packets.

The automated [PDF](report.pdf) covers the synthetic config and PCAP, with a manually reviewed supplement explaining linked live and memory evidence. The CLI's ordinary `analyze` command does not decode the ELF core. The [targeted static-identity analysis](../memory-analysis-20261030-223841/findings.md) located the effective **static** private scalars for both peers. Its output confirms the core SHA-256 and public-key derivation, while keeping secret bytes out of shareable findings. That static-key method alone did not decrypt traffic. The later [session-key test](../memory-analysis-20261030-223841/decryption-attempt.json) authenticated and decrypted 15 first-session transport packets; [content validation](../memory-analysis-20261030-223841/decrypted-validation.json) confirmed the exact lab HTTP payload and DNS answer without exporting plaintext.

## Remaining gates

The [offline disk checkpoint](../ubuntu-offline-disk-20261030-155319/pilot-findings.md) has a verified VDI hash and 65 bundle files matching the live/network copies. [Independent checks on 3 November](../independent-validation-20261103/findings.md) support packet fields/counts and native journal counts/module timestamps, but identify a historical journal integrity failure and unresolved filesystem inconsistencies. Static and first-session transport-key recovery now demonstrate feasible memory artifacts in this one instrumented case. Version-specific broader validation, later-session key recovery, and integrity investigation remain separate work. The 30-run Linux matrix has since been completed and scored; Windows and Rosenpass memory comparison remain open.
