# Ubuntu VM pilot findings

**Case:** `ubuntu-pilot-20261026-234448`  
**Export time:** 26 October 2026, 16:45:00 UTC  
**Evidence type:** Redacted live triage export, not a disk image or an experimental lifecycle run.  
**Source:** [VM export manifest](../../vm-data/wg-pilot-20261026-234448/export-manifest.json) and [case report](case.json).

The bundle contained five exported sources: APT history, dpkg log, dpkg status, `/etc/timezone`, and a generated WireGuard-related journal export. All five exported file hashes matched the values in the VM export manifest when checked on the workstation. The generated journal export contained **zero records** for its seven-day lookback. No configuration file or PCAP was included.

| Observation | Supporting source | Interpretation |
| --- | --- | --- |
| `wireguard-tools` installation logged at **2026-10-15 00:56:29**, in source-local time. | APT `history.log`, line 57. | Package installation event only. |
| `wireguard-tools:amd64` version `1.0.20210914-1ubuntu4` installation logged at **2026-10-15 00:56:34**, in source-local time. | `dpkg.log`, line 11844. | Corroborates package installation. |
| dpkg status lists `wireguard-tools` version `1.0.20210914-1ubuntu4` as `install ok installed` at export time. | `/var/lib/dpkg/status`. | Package was installed when the export was made. |

The analyzer produced **three presence findings**, **two timestamped package events**, **zero peers**, and **zero correlations**. It did not produce a configuration, activation, handshake, tunnel-traffic, or application-activity finding. This means only that the limited export does not contain support for those claims. It does not establish that the VM never used WireGuard: the exporter covered selected paths and only seven days of journal records, while the recorded installation preceded that window.

`/etc/timezone` names `America/New_York`, but the first export omitted its TZif rules. The analyzer therefore retained both package timestamps as **local time with unknown UTC offset** and issued a warning. No UTC conversion is asserted here. A later exporter revision includes the matching zoneinfo file and a public-only runtime inventory for a follow-up pilot.

This pilot validates ingestion of actual APT/dpkg records and the report pipeline. It cannot score artifact recovery, persistence, timeline accuracy, or false-positive rate: no independent lifecycle ground truth, disk image, or matched negative runs were supplied. The [full experiment protocol](../../docs/lab-protocol.md) remains the basis for those results.
