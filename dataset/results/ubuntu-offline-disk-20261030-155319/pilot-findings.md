# Offline disk checkpoint for the 30 October active pilot

This development checkpoint links the [active network/live/memory pilot](../ubuntu-active-20261030-223825/pilot-findings.md) to selected files from the VM disk after the user's shutdown step. It is outside the 30-run controlled lifecycle matrix.

## Acquisition and validation

The [acquisition manifest](../../vm-data/disk-images/ubuntu-offline-20261030-155319.manifest.json) records an exclusive read lock and a 19,760,414,720-byte VDI copy from `2026-10-30T15:53:19.7633685Z` to `15:54:38.7682473Z`. Source-stream and destination SHA-256 match; the destination hash was independently checked again during this analysis:

`d74fa2ed892b8cc60dc2acdb5ef3b09bf12044a181358fd8aa57db02716ee220`

The sparse root-LV [working view manifest](../../vm-data/disk-images/ubuntu-offline-20261030-155319-root-lv.img.manifest.json) describes the same single-segment GPT/LVM layout as the earlier pilot, a 130,992,308,224-byte logical LV, and 18,103 written 1 MiB blocks. All [132 sampled 4 KiB mapping checks](mapping-verification.json) agree with the VDI. This validates sampled mapping, not every byte of the working view.

7-Zip 24.09 extracted 132 selected files (456,676,112 bytes) and reported `Headers Error`, while returning exit code 0. Preserve the [extraction log](extraction-log.txt) and full [filesystem listing](filesystem-listing.txt); a successful extraction exit does not remove the filesystem warning. No repairs were attempted on the VDI or working filesystem.

## What persisted on disk

| Artifact | Observation | Limit |
| --- | --- | --- |
| APT/dpkg records, package status, file list, `wg` and `wg-quick` binaries | Support installation of `wireguard-tools` version `1.0.20210914-1ubuntu4` | Presence and installation evidence alone do not establish a tunnel connection. |
| `/etc/wireguard` | Directory exists and is empty in this extraction | No persistent configuration found there; this is not a full deleted-file or alternate-path search. |
| `/tmp/wg-netlab-20261030-223825` | Synthetic public-key config, PCAP, ground truth, DNS log, workload and worker logs remain | These files were deliberately written by the pilot; they are not automatically generated native WireGuard logs. |
| `/tmp/wg-live-20261030-223905` | Host and both namespace runtime snapshots, plus the VM-side manifest remain | They preserve a past live observation; they do not mean namespace interfaces remained active after cleanup/shutdown. |
| System journals | Five module-load observations including `2026-10-30T15:25:59.243120Z` | Module loading alone does not establish a handshake. |

**All 65 comparable network/live bundle files match the workstation originals byte for byte.** [verification.json](verification.json) records these comparisons. Local `transfer.json` is excluded because it was created on Windows after the VM collection. This links the disk's recorded namespace IPs, public keys, peer endpoints, handshake times, and transfer counters to the earlier live evidence. It does not independently re-observe those volatile values after shutdown.

## Journal and shutdown observations

The parser read 54 journal files and 65,659 ENTRY objects, with 152 keyword candidates. Candidate counts include unrelated messages and are not counts of WireGuard events. There are **32 compression warnings covering 61 compressed DATA objects** whose fields were not decoded because optional LZ4/ZSTD support is unavailable. Some entries therefore have incomplete fields.

The current system journal records `systemd-logind` messages at `15:52:56.184940Z` and `15:52:56.293228Z` indicating a power-off request and power-down start. Its readable records end at `15:52:56.360444Z`. [shutdown-observations.json](shutdown-observations.json) records timestamps and entry offsets.

The journal's raw header state is `1` (ONLINE), and the ext listing includes `RECOVER`. These do not establish a clean final filesystem/journal close. The power-off messages support a shutdown request, while the acquisition's exclusive read lock supports absence of a conflicting file opener at copy time. Neither observation establishes full shutdown completion on its own. The [systemd format reference](https://systemd.io/JOURNAL_FILE_FORMAT/#dirty-detection) distinguishes ONLINE, OFFLINE, and ARCHIVED; normally archived journals must not be labeled dirty solely because their state is `2`.

## Tool corrections and outputs

Windows MAX_PATH handling initially hid 29 long journal filenames from the analyzer. `DirectoryFS` now uses extended Windows paths; the regenerated report includes all 54 extracted journal files. Archived-state handling was also corrected, and the end-to-end test now checks the previously added outer source/destination IP titles. The suite ran 13 tests: 12 passed and the symlink test skipped because Windows denied symlink creation.

The final [case JSON](case.json) and [PDF](report.pdf) contain **77 findings, 21 timeline entries, two packet correlations, and 32 compression warnings**. The findings include coverage/inventory records; they are not 77 independent connection events. The disk-extracted PCAP yields the same two initiations, two responses, three keepalives, and 13 encrypted transport packets as the preserved network source. Four candidate `mac1` matches remain limited public-key correlations, without proof of sender authentication from `mac1` alone.

This pilot now has linked network, live-state, memory, and disk acquisitions. The [3 November independent checks](../independent-validation-20261103/findings.md) support packet fields/counts and native journal entry counts/module timestamps, while identifying one historical journal integrity failure and unresolved filesystem inconsistencies. The automatic case/PDF above retains its original 32 compression warnings; these later native integrity findings are recorded in that validation supplement. A later [native inode review](../native-validation-20261103-165330/findings.md) resolved the syslog inode and orphan pointer chain, while [targeted memory analysis](../memory-analysis-20261030-223841/findings.md) recovered both effective static WireGuard private keys. Independent VDI conversion/extraction checks, a documented clock-offset measurement, session-key/PSK memory work, Windows acquisition and repeated controlled lifecycle runs remain.
