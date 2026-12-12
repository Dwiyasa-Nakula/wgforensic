# Controlled Linux lifecycle procedure v1

**Dated 9 November 2026. Status: procedure fixed; no formal run collected.** This version governs the 30 rows in [run-register.csv](../results/run-register.csv). The five earlier rehearsals and namespace pilots remain outside this matrix. Any later procedural change requires a dated amendment and a note on affected run IDs before those cases are scored.

## Fixed lab and acquisition settings

| Item | Fixed setting |
| --- | --- |
| Client | Ubuntu 24.04 `WGCleanENV`, VirtualBox 7.2.22, powered-off [v3 baseline](../results/formal-preflight/baseline-v3-verification.md) `d136ee20-41b8-4c48-98f7-f6700fb2500a`; restore it independently before **every** row. |
| Peer and outer link | Ubuntu peer at `192.168.56.20` on the isolated host-only network; client `192.168.56.10`; Windows collector traces client VirtualBox NIC 2. Tunnel addresses `10.239.0.1/32` and `10.239.0.2/32`, UDP/51820. |
| Package and logging | Deliberate client installation pins `wireguard-tools=1.0.20210914-1ubuntu4`. V3 disables automatic APT timers and periodic actions. Its recorded journald configuration has no active `Storage=` override, has `ForwardToSyslog=yes`, and stored persistent journal files across a fresh boot. No debug logging is enabled. |
| Workload | One synthetic 1,024-byte HTTP file at `/workload.bin` and one DNS query for `pilot.test`, witnessed separately on the peer. S1 has handshake traffic but no application workload. N1 sends one deliberately non-WireGuard UDP packet to `192.168.56.1:51820`. |
| Timing | Allow 120 seconds after a restored client boot before observation. Observe 60 seconds after each setup/workload stage. For S3/S5, observe 60 seconds after the final action; for S4, allow 120 seconds after restarted SSH availability, then observe 60 seconds. Record actual host and guest UTC times rather than assuming exact sleep duration. |
| Clocks | Save Windows Time status and ten bracketed client samples before and after each run; S1–S5 also sample the peer. A cross-device subsecond timeline is qualified only if host status has Leap 0 and Stratum 1–15 at both ends, each best half-round-trip bound is at most 50 ms, and each guest offset shift is at most 100 ms. Otherwise retain the run but mark fine timing inconclusive. |
| Storage | Preserve each powered-off post-run VirtualBox snapshot and hash **every VDI in its parent chain**. Do not count a snapshot UUID alone as a disk hash. Monitor free space before each row; 30 full clones are outside this procedure. Working clones, when needed for extraction, remain derived copies with separate hashes. |

The chosen package version is the one observed in the S0–S2 rehearsals. If it is unavailable, stop that attempt and record the failure rather than substituting a version. The [Ubuntu automatic-update guide](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) describes the APT timer behavior controlled in v3. [Oracle's snapshot guide](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/working-with-vms.html) explains that each snapshot depends on differencing disks and that live snapshots also save memory state.

## Scenario actions and checkpoints

| Scenario | Action after independent v3 restore | Evidence checkpoint |
| --- | --- | --- |
| N0 | No WireGuard installation or tunnel action. | 60-second outer PCAP, one client live bundle and sanitized export, clean shutdown, powered-off post snapshot. |
| N1 | Send one non-WireGuard UDP payload to the selected outer port. | Same as N0, plus host stimulus record and payload hash. |
| S0 | Install pinned package and create `wg0.conf` and a new synthetic client key; do not activate `wg0`. | Same single post checkpoint; configuration is not evidence of use. |
| S1 | Replay S0, activate peer and client, induce a handshake without HTTP/DNS. | Same single post checkpoint plus independent peer handshake state. |
| S2 | Replay S1, perform the fixed HTTP/DNS workload. | Same single post checkpoint plus peer application logs and payload hash. |
| S3 | Replay S2; collect a **pre-action live bundle** while `wg0` is active; run `sudo wg-quick down wg0`. | After 60 seconds collect a **post-action live bundle** using the same collector, then clean shutdown and post disk snapshot. |
| S4a | Replay S2 and collect pre-action live bundle; reboot the client normally. | After SSH returns, wait 120 seconds and observe 60 seconds; collect post-action live bundle, then clean shutdown and post disk snapshot. |
| S4b | Replay S2 and collect pre-action live bundle; use VirtualBox `controlvm WGCleanENV poweroff` once to simulate abrupt power loss, then start the client. | Start a new outer PCAP segment after power-on; use the same 120+60-second post-restart wait, post-action live bundle, clean shutdown and post disk snapshot. Preserve any crash/journal warnings. |
| S5a | Replay S2 and collect pre-action live bundle; run `sudo wg-quick down wg0`, then delete only `/etc/wireguard/wg0.conf`, `client.key`, and `client.pub` on the disposable client. | After 60 seconds collect post-action live bundle, then clean shutdown and post disk snapshot. Record exact deletion command and UTC time. |
| S5b | Replay S2 and collect pre-action live bundle; run `sudo wg-quick down wg0` then `sudo apt-get purge -y wireguard-tools`. Do not manually delete the admin-created configuration. | After 60 seconds collect post-action live bundle, then clean shutdown and post disk snapshot. Record purge output, exact version and UTC time. |

For S3–S5b, **readable-artifact persistence** compares the same live collector's before and after bundles. The powered-off post disk snapshot supplies an additional post-mortem recovery view. This protocol does **not** claim a matched before/after disk-image persistence rate: a running VirtualBox snapshot would save RAM and consume substantial space, while a powered-off pre-action snapshot would itself alter the lifecycle. Keep live-to-live and live-to-disk observations in separate result columns. A missing file in either view is inconclusive unless that view's collection and permissions were complete.

Start the NIC trace before scenario actions. Keep the host action record, peer logs, and stimulus labels outside analyzer inputs. Hash captured packets, each copied evidence bundle, and the VDI chain. Preserve failed or incomplete attempts with their original run IDs; do not silently rerun them as valid repetitions. A row becomes `collected` only after evidence, snapshot-chain hashes, and a manifest exist. It becomes `invalid` when those checks fail after a scenario starts. Manual labels and tool scoring follow [evidence rules](evidence-rules.md); the three repetitions support descriptive counts, not population claims.

## Qualifications and planned implementation

The imported client image has selected-source negative checks and an unmounted root `e2fsck` pass, but its original installer provenance and separate `/boot` check remain limited. Record those limitations in negative-control interpretation. The S3–S5b runner must implement the actions and paired live collection exactly as above before those rows are collected. This dated procedure does not by itself certify an untested runner.
