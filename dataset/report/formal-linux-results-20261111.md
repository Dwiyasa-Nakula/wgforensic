# Formal Linux WireGuard lifecycle results

**Report date:** 11 November 2026
**Collection period:** 7–10 November 2026 (UTC)
**Scope:** descriptive results and evidence integrity for the controlled Linux matrix; claim-level scoring has not been performed.

## Summary

The [run register](../results/run-register.csv) contains **30 valid runs**, with three valid runs in each of ten conditions, and **four preserved invalid attempts**. The [formal matrix audit](../results/lifecycle-study/formal-matrix-audit-20261110-102409.json) found no referenced-file integrity mismatches. All **495 per-run verification checks** passed across the valid set. The audit covers **33 outer PCAP segments**: one for each valid run and an additional post-restart segment for each of the three valid S4b runs. Every valid run has a powered-off post-run snapshot and a recorded, hashed four-VDI parent chain. These are collection and scenario-consistency checks, not a forensic classifier accuracy score.

The strongest observed distinction is between an active interface and stored installation artifacts. In all **15 valid lifecycle-action runs** (S3, S4a, S4b, S5a, S5b), `wg0` was present in the pre-action live bundle and absent in the post-action live bundle. After S3 and both restart conditions, the pinned package and a redacted `wg0.conf` remained in all nine post-action sanitized exports. After S5a, `wg0.conf` was absent but the package remained installed in all three. After S5b, the package was absent but the administrator-created `wg0.conf` remained in all three. These findings describe this lab configuration and the specified observation windows; they are not estimates of general artifact persistence.

## Method and evidence boundary

Each run independently restored the frozen Ubuntu 24.04 client baseline, snapshot `d136ee20-41b8-4c48-98f7-f6700fb2500a`, and followed the [fixed protocol](../docs/formal-linux-protocol-v1.md). The client and peer used an isolated host-only link, with UDP/51820 for the WireGuard scenarios. The protocol deliberately separated package installation, configuration, handshake, application workload, interface shutdown, reboot, file deletion, and package purge. S2 and later included one synthetic 1,024-byte HTTP transfer and one DNS query, with independent peer records. S1 included handshake activity without that application workload.

Outer captures, client live bundles, sanitized file exports, peer witnesses, action records, clocks, manifests, and powered-off snapshot-chain hashes were retained per run. Per-run verification records check expected evidence and source hashes. The [evidence rules](../docs/evidence-rules.md) govern interpretation: a package record supports software presence; configuration does not prove activation; a passive handshake response does not alone prove authenticated completion; encrypted transport does not identify an HTTP or DNS payload. Peer application records supply the separate workload witness. A negative capture result applies only to its captured interval, and a missing artifact is inconclusive unless availability is established.

## Scenario observations

The counts below are **within the three valid runs per condition**. “No WG structure” refers to the captured outer interval, not every possible time or artifact source. Lifecycle post-state entries come from matched pre/post live collection and sanitized exports; they are not matched pre/post disk images.

| Condition                               | Valid runs | Verified observation                                                                                                                                                                                                            |
| --------------------------------------- | ---------: | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| N0: no WireGuard action                 |        3/3 | No installed `wireguard-tools`, exported `wg0.conf`, live `wg0`, UDP/51820 packet, or WireGuard structure in the observed capture.                                                                                        |
| N1: unrelated UDP control               |        3/3 | One deliberately unrelated UDP stimulus on port 51820 per run; no WireGuard packet structure, package, configuration, or live `wg0` in the checked views. Port number alone therefore did not establish WireGuard activity.   |
| S0: installed and configured            |        3/3 | Pinned package and sanitized `wg0.conf` present. `wg0` remained inactive; no UDP/51820 packet or WireGuard structure was observed in the capture.                                                                           |
| S1: handshake stage                     |        3/3 | Live `wg0`, client and peer handshake state, and outer initiation and response structures were verified. The fixed HTTP/DNS workload had not started.                                                                         |
| S2: application stage                   |        3/3 | S1 evidence plus outer encrypted transport, matching client/peer HTTP records, and peer DNS event. The peer records, rather than encrypted bytes alone, support the application-activity claim.                                 |
| S3: `wg-quick down`                   |        3/3 | Pre-action `wg0` present; post-action `wg0` absent. Package and `wg0.conf` remained present in post-action exports.                                                                                                       |
| S4a: normal reboot                      |        3/3 | Pre-reboot `wg0` present; post-reboot `wg0` absent. Package and `wg0.conf` remained present.                                                                                                                              |
| S4b: abrupt power-off and restart       |        3/3 | Pre-restart `wg0` present; post-restart `wg0` absent. Package and `wg0.conf` remained present. Both PCAP segments were retained per run; the post-restart segments had no UDP/51820 packet in their observed intervals.   |
| S5a: stop and delete three client files |        3/3 | Post-action `wg0` and exported `wg0.conf` absent; pinned package still installed. The action record confirms deletion of `wg0.conf`, `client.key`, and `client.pub`. This does not rule out later recovery from disk. |
| S5b: stop and purge package             |        3/3 | Post-action `wg0` and installed `wireguard-tools` absent; administrator-created `wg0.conf` still present in the sanitized export. Purge logs and action records were retained.                                            |

Representative verification records: [N1](../results/lifecycle-study/linux-N1-01/verification.json), [S0](../results/lifecycle-study/linux-S0-03/verification.json), [S1](../results/lifecycle-study/linux-S1-01/verification.json), [S2](../results/lifecycle-study/linux-S2-03/verification.json), [S3](../results/lifecycle-study/linux-S3-01/verification.json), [S4a](../results/lifecycle-study/linux-S4a-01/verification.json), [S4b](../results/lifecycle-study/linux-S4b-04/verification.json), [S5a](../results/lifecycle-study/linux-S5a-01/verification.json), and [S5b](../results/lifecycle-study/linux-S5b-03/verification.json). The [audit case summaries](../results/lifecycle-study/formal-matrix-audit-20261110-102409.json) identify every valid run and its verification status.

## Time and capture qualifications

The [clock rule](../docs/formal-linux-protocol-v1.md) qualified **22/30 runs** under its host/client/peer subsecond criterion. The remaining eight runs retain valid evidence but must not support a subsecond ordering between host, client, and peer events. A later [scoring review](formal-linux-scoring-results-20261111.md) found that the VirtualBox PCAP timestamps are unanchored to UTC, so this clock qualification does not establish subsecond packet-to-device ordering for any run.

| Conditions               | Qualified / valid |
| ------------------------ | ----------------: |
| N0, N1, S0, S3, S5a, S5b |             18/18 |
| S1, S2                   |               4/6 |
| S4a, S4b                 |               0/6 |

The unqualified IDs are `linux-S1-03`, `linux-S2-04`, all three S4a runs, and `linux-S4b-02` through `linux-S4b-04`. Their individual offset and round-trip measurements are in each `run-manifest.json`. The S4b main and post-restart PCAPs are separate segments, with a capture gap around the power-off and restart; absence of traffic in the second segment is bounded by that segment's observation interval.

## Invalid attempts and procedure changes

Four attempts are preserved as `invalid` in the register and excluded from the 30-run results:

| Invalid ID       | Cause                                                           | Valid replacement |
| ---------------- | --------------------------------------------------------------- | ----------------- |
| `linux-S0-02`  | Ubuntu mirror index mismatch stopped setup before installation. | `linux-S0-04`   |
| `linux-S2-01`  | Peer workload rejected the run ID before the intended workload. | `linux-S2-04`   |
| `linux-S2-02`  | NIC capture finalization failed after workload.                 | `linux-S2-05`   |
| `linux-S4b-01` | VirtualBox reopened and truncated the main pre-restart PCAP.    | `linux-S4b-04`  |

The [APT mirror amendment](../docs/formal-linux-amendment-20261110-apt-mirror.md) made S0-03 and later installations use the frozen baseline package indices while retaining the exact pinned package version. Package-index artifacts and incidental repository traffic across that change are not directly comparable. The [S4b capture amendment](../docs/formal-linux-amendment-20261110-s4b-capture.md) preserved the first PCAP before restarting the VM. Both capture hashes passed for each valid S4b run.

## Interpretation and remaining analysis

The matrix demonstrates that this acquisition workflow captured the intended contrasts: negative controls, configured-but-inactive state, handshake evidence, peer-witnessed application activity, and different post-action combinations of live interface, package, and configuration. The three repetitions per condition provide descriptive consistency within this lab; they do not establish population rates.

At the time of this collection review, claim scoring had not been performed. The subsequent [formal scoring report](formal-linux-scoring-results-20261111.md) gives narrow package, configuration, and capture-bounded packet metrics, plus a matched *live-to-live* artifact comparison. Artifact recovery from disk, matched pre/post disk-image persistence, and examiner time remain unmeasured. The powered-off post snapshots provide a separate *post-mortem disk* view. The [audit](../results/lifecycle-study/formal-matrix-audit-20261110-102409.json) checked stored VDI-chain records and their hashes, but did not rehash the underlying VDI bytes during the matrix-wide audit; per-run finalization had hashed each full chain. Ground-truth manifests and peer witness files remained outside analyzer inputs under the [evidence rules](../docs/evidence-rules.md).
