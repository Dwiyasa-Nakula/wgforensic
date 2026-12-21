# Independent pilot validation: 3 November 2026

All three requested checks have now been executed. Packet dissection agrees with the prototype. Native journal reading agrees on entry counts and module-load times, with one journal integrity failure. Native filesystem checking reports unrepaired inconsistencies. These results do not constitute an unconditional validation pass.

## Results

| Check | Result | Primary local record |
| --- | --- | --- |
| TShark 4.2.2 packet comparison | Matching fields/times for four handshake packets; matching 2 initiations, 2 responses, 3 keepalives and 13 other transport packets; PCAP hash unchanged | [TShark comparison](../independent-pcap-20261103/comparison.json) |
| Native journal reading, systemd 255 | All 54 files exported successfully; 65,659 native entries match the custom total; all five module-load timestamps agree; no non-JSON output lines | [Journal comparison](../native-validation-20261103-155655/native-comparison.json) |
| Journal structural verification | 53 files passed; one historical `.journal~` file failed with an invalid internal hash | [Failure log](../native-validation-20261103-155655/journal-10-verify.txt) |
| Journal input preservation | All 54 before/after SHA-256 comparisons match | [Journal comparison](../native-validation-20261103-155655/native-comparison.json) |
| Native ext header reading | `dumpe2fs` succeeded; `needs_recovery` present despite the separate `Filesystem state: clean` field | [Header](../native-validation-20261103-160254/dumpe2fs-header.txt) |
| Native filesystem consistency, e2fsprogs 1.47.0 | `e2fsck -f -n` returned **4**, reporting unrepaired inconsistencies; journal replay explicitly skipped | [Read-only fsck log](../native-validation-20261103-160254/e2fsck-read-only.txt) |
| Read-only native inode lookup, debugfs 1.47.0 | Inode 657894 resolves to `/var/log/syslog`; five zero-link orphan inodes have no resolved pathname | [Inode follow-up](../native-validation-20261103-165330/findings.md) |

## Historical journal integrity failure

File: `system@00065ede432f1e50-0ad6e4e191c11f3c.journal~`.

Native verification reports an invalid internal hash at object offset `0x4fff90` (5,242,768 bytes). The reader nevertheless exports 2,521 entries from this file. Readability and matching entry counts therefore do not establish complete structural integrity.

The custom coverage record places this file between `2026-10-28T02:55:33.232913Z` and `03:35:01.534871Z`. The native helper found no module-load events in it. The active `system.journal` is among the 53 files passing native verification, and the 30 October module-load observation agrees between readers. Retain the failed file and annotate its limitations; do not remove it from the dataset or treat all its fields as independently verified.

The custom parser's 32 compression warnings remain: native agreement on entry count and selected timestamps does not prove that all compressed fields were decoded by the custom implementation.

## Filesystem inconsistencies

The native checker reports:

- An extent exceeding the allowed value and an incorrect `i_blocks` count for inode **657894**.
- Orphan-list issues, including inodes **2621504, 2621508, 2621510, 2621593 and 2621604**.
- Block/inode bitmap differences and inconsistent free-block/free-inode counters.

The existing 7-Zip listing associates inode 657894 with **`/var/log/syslog`**. A subsequent read-only native `debugfs` lookup independently confirmed that path. The other five inodes have zero links and no resolved current pathname; 7-Zip's `[UNKNOWN]` is not a recovered original filename. [The inode follow-up](../native-validation-20261103-165330/findings.md) records each native stat, the orphan chain and the limits of those observations. Its apparent 1970 `dtime` dates represent orphan-list pointers for the linked entries, not dependable deletion timestamps.

The current selected extraction did not include `/var/log/syslog`; that file was not an input to the existing disk report. The reported module-load findings instead come from journals. This limits the direct effect on those findings but does not establish completeness of the filesystem extraction.

Because journal replay was deliberately skipped, these inconsistencies could involve pending transactions. Other causes, including filesystem damage or a conversion/reader issue, remain possible. The observations do not establish the unique cause of 7-Zip's `Headers Error`, and the warning must not be dismissed as cosmetic. A superblock's separate `clean` field does not override the recovery flag and fsck output.

## What is validated and what remains

The pilot's packet fields/counts, journal entry-count agreement, five selected journal timestamps, and journal input preservation have independent supporting checks. One historical journal has a confirmed native integrity failure, and filesystem consistency has not passed. No repairs were performed by the validation commands.

The targeted read-only native `debugfs` resolution/stat inspection is complete. The filesystem inconsistency and 7-Zip warning remain unresolved. A later investigation could independently convert or extract the VDI, and any journal replay or repair experiment must use a separate disposable working copy with before/after hashes. It must not replace preserved evidence or be reported as the original state.

For the controlled lifecycle study, prepare a documented clean baseline rather than assuming this development VM has clean historical logs. Retain this pilot as a documented case with integrity limitations. A later [targeted read-only core analysis](../memory-analysis-20261030-223841/findings.md) recovered both effective static WireGuard private keys; session-key and Rosenpass-PSK recovery remain untested. Formal recovery/accuracy/persistence scoring remains pending.
