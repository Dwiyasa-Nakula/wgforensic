# Rosenpass-assisted WireGuard pilot: verified results

Status: **completed S7 development pilot**, outside the held-out lifecycle matrix. The initial negotiated PSK was confirmed installed at both WireGuard peers before their first handshake; the controlled workload succeeded and a second installed PSK epoch was observed.

## Tool and evidence provenance

- Source [bundle](../../vm-data/wg-rosenpass-20261103-234948): run `7c4adf2d`, created `2026-11-03T16:50:16.107220Z`.
- Rosenpass **0.2.3**, release commit `512fe426be9281366d92a910d391fe8ddd72bd10`; [tool provenance](../../vm-data/wg-rosenpass-20261103-234948/tool-provenance.json) and official release metadata retained.
- Native archive: `rosenpass-x86_64-linux-0.2.3.tar`, 4,802,560 bytes. SHA-256 `53158a8c339e3be1a9520b91c33a9e83eab05ea49af346cdb7e6eec522f2318b` matches GitHub's release-asset digest. This is same-source release consistency, not independent publisher-signature verification.
- Installed binary SHA-256 recorded by the guest: `76eab37359084d11c4abd4f3ed9d0e1994db5b6b3bdf7b4744f082ec410a103b`.
- All **16 exported file sizes and hashes** were checked again locally and matched the guest manifest. PCAP and 1,024-byte workload also match their ground-truth hashes. [pilot-verification.json](pilot-verification.json) records these checks and acceptance results.
- The 11,650-byte PCAP SHA-256 is `87b77e2fe0c37b64c0c1f86d3bdad0637d98cfea96944a0ce545c7b71314e49c`.
- Source ownership/ctime changed for SCP access; [transfer.json](../../vm-data/wg-rosenpass-20261103-234948/transfer.json) records the operation. Modified times and file contents were preserved.

The earlier [asset-selection preflight failure](../rosenpass-preflight-20261103-233839/findings.md) is retained as a failed preparation attempt; it is not a network run.

## Observed sequence

All times are UTC on 3 November 2026; add seven hours for Jakarta.

| Observation | Time |
| --- | --- |
| Rosenpass server/client processes started | `16:50:18.085455` / `16:50:18.087043` |
| Equal negotiated PSKs confirmed installed at both WG peers; no prior WG handshake | `16:50:18.338585` |
| WG initiation/response in PCAP | `16:50:18.406285` / `16:50:18.406523` |
| Both endpoints corroborate initial WG handshake | `16:50:18.437677` |
| HTTP 1,024-byte transfer verified | `16:50:19.142426` |
| DNS response `pilot.test → 10.239.0.2` received | `16:50:19.308838` |
| Observation/memory window opened | `16:50:19.641707` |
| Second distinct negotiated PSK confirmed installed at both WG peers | `16:52:28.703267` |
| Observation window closed | `16:53:19.859618` |

The recorded interval between the initial installed-key gate and the second installed epoch is **130.364682 seconds**. This is a timestamp difference between guest checks, with polling/asynchronous delivery latency; it is not a precise measurement of the protocol's rekey timer. Each process log has two `exchanged` notifications and no `stale` notification. These are instrumented endpoint observations; secret PSKs were compared transiently and deliberately excluded from the export. Reviewers cannot recompute PSK equality from the public export alone.

The final WG latest-handshake values still refer to the initial exchange. A later installed PSK is not evidence that an existing WG traffic session immediately renegotiated or used that second PSK. This run verifies the initial integration and later installation, without making that stronger session claim.

## Network and identifiers

| Role | Client | Server |
| --- | --- | --- |
| Namespace | `wr-c-7c4adf2d` | `wr-s-7c4adf2d` |
| Packet-observed Rosenpass endpoint | `172.31.254.1:9999` | `172.31.254.2:9999` |
| Packet-observed WG endpoint | `172.31.254.1:51821` | `172.31.254.2:51820` |
| Tunnel address | `10.239.0.1` | `10.239.0.2` |
| Final WG received / sent bytes | `1900 / 1012` | `1012 / 1900` |

WireGuard public keys match the synthetic public configuration and runtime peer identifiers. Each exported Rosenpass public key is **524,160 bytes**; these are separate identities from the WG keys. The SSH transfer address `192.168.1.22` is the VM LAN connection address, not the namespace packet source or tunnel IP. A public Internet address beyond NAT was not measured.

## Independent packet comparison

The [case JSON](case.json), [HTML](report.html) and [PDF](report.pdf) contain seven config/WG findings, eight timeline entries, one initiation/response correlation and no parser warnings. [TShark comparison](tshark-comparison/comparison.json) agrees on all compared handshake fields/timestamps and WG flows:

| WireGuard packet category | Count |
| --- | --- |
| Initiation | 1 |
| Response | 1 |
| Keepalive | 2 |
| Other encrypted transport | 13 |

Both handshake packets have candidate-recipient MAC1 matches. MAC1 alone does not authenticate the sender; the separately recorded endpoint checks support the narrow successful-handshake claim here.

TShark also observes **eight UDP datagrams on port 9999**, in two four-packet groups. Total UDP payload is 4,928 bytes. [rosenpass-udp.tsv](rosenpass-udp.tsv) records frame numbers, times, directions, ports and lengths. These datagrams are associated with the controlled Rosenpass processes and endpoint events; the current parser does not decode/authenticate the Rosenpass protocol.

The automated PDF covers the generated public WG configuration and WG packet interpretation. Rosenpass process/PSK-epoch evidence is documented here and in `pilot-verification.json`.

## Comparison scope and remaining work

The [earlier plain-WG pilot](../ubuntu-active-20261030-223825/pilot-findings.md) used the same synthetic HTTP/DNS workload and namespace addresses. The records support this descriptive comparison:

| Observable | Plain WG, 30 October | Rosenpass-assisted WG, 3 November |
| --- | --- | --- |
| Workload | 1,024-byte HTTP file; `pilot.test` resolved to `10.239.0.2` | Same file hash, byte count, DNS name and answer |
| Namespace outer / tunnel IPs | `172.31.254.1` / `.2`; `10.239.0.1` / `.2` | Same address choices, with separate namespace identities |
| WG initiation / response | 2 / 2 | 1 / 1 |
| WG keepalive / other encrypted transport | 3 / 13 | 2 / 13 |
| Rosenpass-specific evidence | Not part of that pilot | Two public keys and process logs; eight UDP/9999 datagrams; two installed PSK epochs checked in the guest |
| Observation window after workload | 300 seconds | 180 seconds |
| Linked memory / offline disk checkpoint | October VM core and VDI retained | None supplied for this run |

The plain run's second WG handshake occurred about 25 seconds after its first; the Rosenpass run's later PSK installation did not have a corresponding second WG handshake in the capture. The runs differ in date, duration and acquisition coverage, and were not randomized matched controls. Packet-count differences do not estimate Rosenpass overhead, performance or a causal effect.

No Rosenpass-specific RAM image or offline disk checkpoint was supplied with this bundle, and no keys were recovered from arbitrary RAM. The original October disk/core remain the retained evidence for that earlier case. This pilot does not resolve that disk's integrity limitations, freeze the research baseline, complete Windows collection or finish the 30-run evaluation. See [the S7 protocol](../../docs/rosenpass-pilot.md) for reproducibility and scope.
