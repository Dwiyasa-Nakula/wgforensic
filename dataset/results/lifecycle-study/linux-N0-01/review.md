# Formal N0-01 review

Reviewed 9 November 2026. This is the first of 30 planned controlled Linux rows; it is a negative control and is not a persistence or accuracy measurement.

| Evidence | Result |
| --- | --- |
| Baseline and register | Restored v3 baseline `d136ee20-41b8-4c48-98f7-f6700fb2500a`; `run-register.csv` marks `linux-N0-01` collected. The preflight used was `preflight-20261109-155556.json` with all 16 checks true. |
| Observation and PCAP | Observation from `2026-11-09T15:59:16.4154211Z` to `16:00:16.4192343Z`; NIC 2 captured `15:59:05.8183523Z` to `16:00:30.1695732Z`. PCAP SHA-256 `213abb270fb8387fc7bf7b1cacb6364aed9731a2a26367c7c5237a891da6a378` matches the file. The verifier counted 17 UDP packets, none on port 51820 and no WireGuard structures. An independent TShark read also found zero UDP/51820 and zero decoded WireGuard frames. |
| Client state | The verifier passed 9/9 checks: 26 live file hashes and six sanitized-export file hashes matched, `wireguard-tools` was absent, no `wg0` link was present, and no `/etc/wireguard/` configuration was exported. The journal export listed zero WireGuard-specific records. |
| Post-run disk | Powered-off snapshot `linux-N0-01-post` has UUID `da861dd7-456b-4b84-8aab-622130b80dc3`. `disk-chain.json` hashes all four required VDIs; its first three UUIDs and hashes match the frozen v3 chain. The post-run tip VDI is SHA-256 `456f8c1b26fe336bcc32563b8e8364236c407fda4994663940639785850b229a`. |
| Timing | Client offset moved from +84.664 ms to +74.663 ms, a 10.001 ms shift. Best half-round-trip bounds were 3.276 and 2.598 ms; Windows Time was synchronized at both samples. The manifest marks subsecond timing qualified for this run. |

The negative packet finding applies only to this captured interval. The imported baseline's provenance and separate `/boot` filesystem check remain study qualifications. `run-notes.md` retains unfilled template headings and an appended observation record; the capture, clock, verification, and snapshot manifests supply the corresponding measured values. This review is a later interpretation and does not modify any hashed acquisition source.
