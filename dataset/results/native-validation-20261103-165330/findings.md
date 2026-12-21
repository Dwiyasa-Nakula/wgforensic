# Read-only native inode follow-up

The user ran `validate-native-linux.py --inodes` under WSL using debugfs 1.47.0. [native-comparison.json](native-comparison.json) records metadata-only `ncheck`/`stat` requests against the unmounted derived root-LV image, without `-w`, journal replay or repairs. Command completion indicates diagnostics were collected; the interpretation below follows inspection of those logs.

## Native path confirmation

[inode-paths.txt](inode-paths.txt) independently confirms **inode 657894 → `/var/log/syslog`**, agreeing with the earlier 7-Zip listing. [Its native stat](inode-657894-stat.txt) reports a regular file, size 3,657,536 bytes, one link, blockcount 7,152 and an extent covering logical blocks 512–895 at physical blocks 199168–199551. The preceding read-only fsck flagged that extent and block count; native path resolution confirms the affected filename but does not repair or resolve the inconsistency.

`/var/log/syslog` was not among the selected files used in the current automated disk report. The module-load findings came from journals. This limits direct impact on those particular findings; it does not establish complete filesystem integrity or justify removing the 7-Zip warning.

## Orphan-list interpretation

Native lookup resolves no current pathname for the other five inodes, and all five stat records show **zero links**. No file contents were dumped and no original filenames were recovered.

| Inode | Size | Raw `i_dtime` / next orphan |
| --- | --- | --- |
| 2621604 | 4,276 bytes | `0x00280040` → 2621504 |
| 2621504 | 4,761 bytes | `0x00280046` → 2621510 |
| 2621510 | 32,768 bytes | `0x00280044` → 2621508 |
| 2621508 | 64 bytes | `0x00280099` → 2621593 |
| 2621593 | 4,276 bytes | No dtime line printed; preceding fsck reports zero |

The earlier superblock dump names 2621604 as the first orphan. The observed values therefore describe the chain:

`2621604 → 2621504 → 2621510 → 2621508 → 2621593 → 0`

Traditional ext4 orphan tracking reuses `i_dtime` to hold the next orphan inode number. Consequently, debugfs's rendered **January 1970 dates must not be treated as real deletion timestamps** for these linked entries. This follows the [kernel's ext4 orphan documentation](https://docs.kernel.org/filesystems/ext4/orphan.html) and the matching inode-number values in these logs.

Zero link counts and an orphan chain do not identify these files as VPN configurations, keys or user actions. Their contents and original names remain unknown. A coherent-looking chain also does not override fsck's bitmap/counter/orphan errors or certify the filesystem clean.

## Conclusion

The native reader confirms the syslog association and explains why some raw deletion-time displays are misleading. The filesystem's `needs_recovery` state and unrepaired inconsistencies remain; the exact cause of 7-Zip's warning is not uniquely established. Any later replay/repair experiment belongs on a separate disposable copy with before/after hashes. The preserved VDI and selected evidence remain unchanged by these requested read-only commands. See [the independent-validation report](../independent-validation-20261103/findings.md) for the journal failure and broader limitations.
