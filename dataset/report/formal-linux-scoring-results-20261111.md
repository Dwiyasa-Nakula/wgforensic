# Formal Linux scoring and lifecycle analysis

[Download the formatted PDF report](../results/formal-scoring-v2/report.pdf).

**Date:** 11 November 2026  
**Population:** 30 valid controlled Linux runs; four invalid attempts excluded.  
**Tool:** frozen `wgforensic` 0.1.0 source, SHA-256 `d054e775ee3d03208126dc429ee4315e77c2fcd80d55d85cf5b301a6e516f905`.

## What was scored

The [v1 scoring contract](../docs/formal-linux-scoring-v1.md) fixed claim identities, negative units, source modes, and checkpoint windows before the formal CLI run. The [lock](../results/formal-scoring-v1/evaluator/lock.json) records the scoring-specification, script, register, and tool-source hashes. The preparation script copied only sanitized client `evidence/` trees and allowed PCAPs into [45 opaque-ID input views](../results/formal-scoring-v1/blind-inputs): 30 main views and 15 lifecycle post-action views. It checked copied file hashes against export and capture manifests. The evaluator-only [mapping](../results/formal-scoring-v1/evaluator/mapping.json), ground truth, live bundles, peer records, and action records were kept outside those input folders. This is input blinding, not a claim that a separate human examiner was blind to the wider workspace.

The unchanged CLI completed [108 invocations](../results/formal-scoring-v1/analysis/completion.json) with zero process failures: filesystem-only, PCAP-only, and combined for all 30 main views; filesystem-only for 15 post views; and PCAP-only for the three S4b post-restart views. The [saved case outputs](../results/formal-scoring-v1/analysis) were written before the evaluator read the opaque-ID mapping and scored the claims. The eligible main-view claim unit is `(run, claim, client/peer or interface identity, main observation segment)`. Each claim has 30 positive-or-negative units. A current package/configuration state is scored at the export checkpoint; packet claims are scored within the exact copied capture.

## Timestamp discovery and scoring amendment

The original v1 rule required packet timestamps to fall within the collector's absolute UTC trace interval. Every network finding in the 21 WireGuard-positive main captures instead carried a PCAP timestamp in **1970**, while collector trace records are dated **2026**. For example, the saved `linux-S2-03` initiation was decoded as `1970-01-01T00:04:14.531965Z` although its trace record starts at `2026-11-10T04:22:59.8814821Z`. The raw trace clock's origin has not been independently established. The CLI labels these times as UTC, which is unsupported for these VirtualBox captures.

The [v1 metrics](../results/formal-scoring-v1/evaluator/metrics.json) are preserved: their network columns show zero true positives only because the absolute-time rule rejected all network findings. They measure a **clock-domain compatibility failure**, not packet-structure recall. The dated [v2 amendment](../docs/formal-linux-scoring-v2-timestamp-amendment.md) uses capture membership, packet locator, type, direction, port, and handshake-index correlation for network claim windows; it does not assign absolute UTC to packet times. Its [separate score](../results/formal-scoring-v2/metrics.json) was computed from the saved v1 case outputs without rerunning or changing the tool.

## Claim results

The table combines the unchanged v1 filesystem-state scores with the v2 **capture-bounded** network scores for the 30 main views. All quantities are counts of predefined run-level claim units, not individual packets or general population estimates. Precision is `TP/(TP+FP)`, recall is `TP/(TP+FN)`, and false-positive rate is `FP/(FP+TN)`.

| Main-view claim | Eligible input | TP | FP | FN | TN | Precision | Recall | FP rate |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Pinned package currently installed | Filesystem or combined | 24 | 0 | 0 | 6 | 1.00 | 1.00 | 0.00 |
| Readable `wg0.conf` currently present | Filesystem or combined | 24 | 0 | 0 | 6 | 1.00 | 1.00 | 0.00 |
| Handshake initiation observed | PCAP or combined | 21 | 0 | 0 | 9 | 1.00 | 1.00 | 0.00 |
| Correlated handshake response observed | PCAP or combined | 21 | 0 | 0 | 9 | 1.00 | 1.00 | 0.00 |
| Non-empty encrypted tunnel transport observed | PCAP or combined | 18 | 0 | 0 | 12 | 1.00 | 1.00 | 0.00 |

The [v1 claim-unit CSV](../results/formal-scoring-v1/evaluator/claim-units.csv) and [v2 network claim-unit CSV](../results/formal-scoring-v2/network-claim-units.csv) retain each run's prediction and outcome. Source modes with no eligible input for a claim were excluded from its denominator. Filesystem-only and combined scores agree for package/configuration; PCAP-only and combined scores agree for the three packet claims. These five units do not measure whether combined evidence improves candidate-key correlation, so that research question remains open.

For the **15 post-action filesystem views**, the tool identified package state in 12 positives and three negatives and configuration state in 12 positives and three negatives, with no errors under these narrow rules. The three **S4b post-restart** capture views supplied nine additional negative packet-claim units, with no positive output. Precision and recall are undefined for those all-negative post-restart packet groups; their observed false-positive rate is 0/3 for each packet claim. See the [full metrics](../results/formal-scoring-v1/evaluator/metrics.json) and [v2 metrics](../results/formal-scoring-v2/metrics.json) for separate mode and view counts.

These are internally controlled lab results with only three valid runs per condition. The earlier integrity verifier and tool share the WireGuard packet-structure decoder, so the PCAP structure score is **not an independent validation of that decoder**. The independent lab actions and peer/client records support the positive scenario stages, but an external parser or manually adjudicated packet sample is still needed for a stronger validation claim. A zero observed false-positive count across these selected negatives does not imply a zero real-world false-positive rate.

## Lifecycle artifacts: paired live views and disk views

The [per-run lifecycle inventory](../results/formal-scoring-v1/evaluator/lifecycle-inventory.csv) compares 15 matched pre/post pairs from the same live collector and sanitized exporter. All 15 pairs passed the stored integrity and scenario checks. “Present” refers to that view's directly observed interface or exported artifact, not guaranteed recovery from a disk image.

| Action | Pairs | `wg0` pre → post | Package pre → post | `wg0.conf` pre → post |
| --- | ---: | ---: | ---: | ---: |
| S3, normal `wg-quick down` | 3 | 3 → 0 | 3 → 3 | 3 → 3 |
| S4a, normal reboot | 3 | 3 → 0 | 3 → 3 | 3 → 3 |
| S4b, abrupt stop and restart | 3 | 3 → 0 | 3 → 3 | 3 → 3 |
| S5a, stop and delete client files | 3 | 3 → 0 | 3 → 3 | 3 → 0 |
| S5b, stop and purge package | 3 | 3 → 0 | 3 → 0 | 3 → 3 |
| **Total observed pre/post states** | **15** | **15 → 0** | **15 → 12** | **15 → 12** |

Thus the matched **live-to-live** observations show `wg0` present after 0/15 actions, the package present after 12/15, and `wg0.conf` exported after 12/15. These are action-specific descriptive counts, not a disk recovery rate. The [lifecycle summary](../results/formal-scoring-v1/evaluator/lifecycle-summary.json) lists the three conditions separately.

Each lifecycle run also has a powered-off post-run VirtualBox snapshot and a hashed four-VDI chain record. The 15 chain records form a **separate post-mortem disk view**. No VDI content was mounted or extracted for this scoring run, so disk-level readable-artifact recovery, deleted-file recovery, and matched pre/post disk-image persistence are **unmeasured**. The [matrix audit](../results/lifecycle-study/formal-matrix-audit-20261110-102409.json) checked stored chain records but did not rehash VDI bytes; per-run finalization had hashed the full chains.

## Claims this run cannot make

- The CLI did not ingest client live-state bundles or peer HTTP/DNS logs. Active `wg0`, authenticated handshake completion, and specific HTTP/DNS application actions are therefore not included in its accuracy denominator. Encrypted transport by itself does not establish application content.
- The host/client/peer clock check qualified 22/30 runs for its specified subsecond condition, but **none of the VirtualBox PCAPs has a verified absolute UTC anchor**. Packet-to-host/client/peer timeline error and order agreement remain inconclusive, including for those 22 runs.
- No manual examiner baseline, examiner-time comparison, raw-disk extraction accuracy, or post-mortem recovery rate was measured. The CLI's 1970 packet timestamps should not be cited as UTC event times in a forensic conclusion.

At the close of the initial score, packet-clock validation and a separate read-only post-snapshot examination remained open. The follow-up below records the completed structural and current-file checks; an absolute trace-clock conversion remains unestablished.

## Post-scoring follow-up: independent packet check and disk snapshots

The [capture-specific clock and TShark audit](../results/formal-independent-pcap-audit/audit.json) checked all 30 main captures and three S4b post-restart segments. TShark 4.2.2 agreed with the frozen analyzer's saved packet observations and flow counts in **33/33 segments**. It saw 21 initiations, 21 responses, 253 non-empty transport packets, and 85 encrypted empty keepalives across those segments. This is an independent *structural dissection* check, not cryptographic peer authentication or ground-truth accuracy. A [timestamp notice](../results/formal-scoring-v1/analysis/TIMESTAMP-NOTICE.md) now accompanies the unchanged v1 case outputs. The raw PCAP counter begins within 0.000573 seconds of zero in every segment, while its span does not match the collector's UTC trace interval; no conversion to absolute UTC is supported.

The [read-only post-snapshot examination](../results/formal-disk-analysis-v1/observations.json) reconstructed each of the **15** preserved VDI parent chains in memory, mapped the root LV, and read selected current ext4 files without mounting, journal replay, or writing raw configurations. It checked recorded VDI size, mtime and UUID against the previously hashed chain records; it did not rehash the VDI bytes. The targeted ext4 reader matched [7-Zip on five files](../results/formal-disk-analysis-v1/ext4-reader-validation.json) in a prior derived LV view. Across the 15 post-run snapshots, 72 selected files were present, three `wg0.conf` paths were absent, and **75/75** selected file-presence or source-hash checks agreed with the matched post-action exports.

The [separate disk-artifact score](../results/formal-disk-analysis-v1/score.json) compares each snapshot's **current** package and configuration state with its successful lifecycle action after-state, or for reboot/restart with the verified post-action export checkpoint. Package: 12 TP, 3 TN, 0 FP, 0 FN. `wg0.conf`: 12 TP, 3 TN, 0 FP, 0 FN. In S5a, the configuration path is absent on all three post disks while the package remains installed; in S5b, the package is absent from current `dpkg` status on all three while the admin-created configuration remains. Both `dpkg.log` and APT history persist in every post disk, with WireGuard installation entries in 15/15 and purge entries in the three S5b runs. A log entry records a past package event; it does not prove current installation or tunnel use.

These disk results are **not** a deleted-file recovery rate, a full filesystem-integrity check, or a time-to-examine measure. The post export and post snapshot are close in time and do not form fully independent populations. For S4a/S4b, the post export also supplies the package/configuration reference, so the 15-run disk score measures agreement with that checkpoint. The original five-claim analyzer score above remains a separate assessment of sanitized inputs and outer captures; it did not ingest these VDI contents.
