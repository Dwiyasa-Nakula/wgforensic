# Pilot evaluation status

The prototype and linked Linux acquisition have measured results. They are development/pilot results, outside the 30 planned controlled lifecycle runs. Integrity and consistency checks below do not estimate artifact recovery, precision, recall, or persistence.

| Completed check | Measured result | Source |
| --- | --- | --- |
| Active pilot file sizes and hashes | 59/59 matched: 56 live files, PCAP, payload, memory core | [Verification](ubuntu-active-20261030-223825/verification.json) |
| Targeted October VM-core analysis | Both lab peers' effective static private keys found; core hash matched; candidate scalars derived the saved public keys | [Memory findings](memory-analysis-20261030-223841/findings.md) |
| Independent TShark 4.2.2 dissection, 3 November | Matching handshake fields/timestamps and flow counts: 2 initiations, 2 responses, 3 keepalives, 13 other transport packets; capture hash unchanged | [TShark comparison](independent-pcap-20261103/comparison.json) |
| Native journal comparison, 3 November | 54/54 exports succeeded; 65,659 entries and five module-load timestamps agree; all hashes unchanged; 53/54 files pass structural verification | [Independent findings](independent-validation-20261103/findings.md) |
| Native filesystem consistency, 3 November | Read-only e2fsck returned 4 with unrepaired inconsistencies; pending journal replay prevents a unique root-cause conclusion | [Filesystem check](native-validation-20261103-160254/e2fsck-read-only.txt) |
| Native inode follow-up, 3 November | syslog inode independently confirmed; five unlinked inodes have an orphan-pointer chain, not reliable 1970 deletion times | [Inode review](native-validation-20261103-165330/findings.md) |
| Rosenpass S7 development pilot | 16/16 exported files match; initial PSK installation before first WG handshake, successful workload, two installed epochs with 130.364682-second observed interval | [S7 findings](rosenpass-20261103-234948/pilot-findings.md) |
| Public keys, endpoints, tunnel IPs, counters, latest handshake, candidate MAC1 consistency | 10/10 defined checks passed on this pilot | [Correlation checks](ubuntu-active-20261030-223825/correlation-checks.json) |
| Disk-extracted network/live bundle consistency | 65/65 comparable files matched workstation copies | [Disk verification](ubuntu-offline-disk-20261030-155319/verification.json) |
| Sparse LV mapping samples | 132/132 sampled 4 KiB ranges matched the VDI | [Mapping checks](ubuntu-offline-disk-20261030-155319/mapping-verification.json) |
| Software test suite | Latest run: 20 passed; one skipped because Windows denied symlink creation | [Test instructions](../README.md#9-checks-and-interpretation-limits) |
| Disk/journal parsing | 54 journal files, 65,659 ENTRY objects; 32 warnings covering 61 undecoded compressed DATA objects | [Disk findings](ubuntu-offline-disk-20261030-155319/pilot-findings.md) |

The extracted bundles include deliberate experiment outputs. Their survival and matching hashes do not measure recovery of native WireGuard artifacts across lifecycle states. The ten consistency checks are selected assertions on one development case, not a held-out accuracy score. Journal ENTRY objects can have incomplete fields, and the filesystem extraction has a 7-Zip header warning.

## Research questions

| Question | Current result | Required to finish the planned study |
| --- | --- | --- |
| RQ1: Which artifacts survive lifecycle events? | Selected installation, binary, module-load and deliberately saved pilot artifacts observed on disk | Controlled before/after runs for disconnect, reboot, power loss, deletion and uninstall, plus negative controls and repetitions |
| RQ2: What does combined disk/PCAP analysis add? | Worked example linking namespace public keys, endpoints, packet exchanges and saved disk records | Score disk-only, PCAP-only and combined outputs against independently labeled held-out cases |
| RQ3: How accurate and efficient is the tool compared with manual examination? | Passing regression checks and inspectable case outputs | Fixed scoring units, independent positives/negatives, manual examiner baseline and timed runs |

## Why formal evaluation remains pending

[The run register](run-register.csv) contains 30 planned runs and no completed held-out evaluation rows. There is no frozen scored event inventory providing TP/FP/FN/TN, no independently verified artifact denominator, no paired baseline/checkpoint series for persistence rates, and no manual examination timing. The integrity checks above cannot supply those missing measurements.

Current delivery: a functioning prototype, linked acquisition pilot, forensic reports, targeted static-key recovery and tutorial. Remaining delivery under the original plan: independently validated controlled experiments and their research metrics. Windows comparison, session-key/PSK memory work and matched Rosenpass memory acquisition remain separate pending work.
