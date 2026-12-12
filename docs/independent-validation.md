# Independently validate the saved Linux pilot

These steps use the retained 30 October evidence. The original Ubuntu VM can remain off. Use Windows PowerShell for step 1 and rebuilding the filesystem view, then your WSL Ubuntu terminal for native Linux checks. No new tunnel run or disk acquisition is needed.

**Executed results:** [The 3 November validation report](../results/independent-validation-20261103/findings.md) records all three checks. Packet fields/counts and journal entry counts/module timestamps agree. One historical journal fails native verification; fsck returns 4 with unrepaired inconsistencies. These are completed checks with unresolved integrity issues, not an unconditional pass.

The helper now prints `review_required` and exits with code 1 when native checks fail or comparisons disagree, while preserving the result folder. The earlier executions only printed the log folder; they have already been reviewed, so rerunning them just to obtain the newer status field is unnecessary.

## 1. Compare packets with Wireshark/TShark

This check has already been executed here with TShark 4.2.2. [comparison.json](../results/independent-pcap-20261103/comparison.json) records matching message counts, handshake frame numbers, directions, ports, sender/receiver indices, timestamps within one microsecond, and transport/keepalive flows. The PCAP hash remained unchanged.

| Packet category | wgforensic | TShark |
| --- | --- | --- |
| Initiation | 2 | 2 |
| Response | 2 | 2 |
| Keepalive | 3 | 3 |
| Other encrypted transport | 13 | 13 |

To reproduce from the project folder in PowerShell, choose a new output folder:

```powershell
python '.\scripts\validate-pcap.py' --pcap '.\vm-data\wg-netlab-20261030-223825\traffic.pcap' --case '.\results\ubuntu-active-20261030-223825\case.json' --output '.\results\my-tshark-check'
```

The helper defaults to `C:\Program Files\Wireshark\tshark.exe`. Override with `--tshark 'path\to\tshark.exe'` if necessary. It saves `comparison.json`, `tshark-packets.tsv`, and stderr. All four top-level `checks` values should be `true`. An existing output folder is rejected so a previous validation record is preserved.

For a manual demonstration, open `vm-data/wg-netlab-20261030-223825/traffic.pcap` in Wireshark. If necessary, use **Analyze → Decode As** and select WireGuard for UDP ports 51820/51821. Apply these display filters and compare the displayed packet counts:

```text
wg.type == 1
wg.type == 2
wg.keepalive
wg.type == 4 && !wg.keepalive
```

The two initiation/response pairs are frames **4/5** and **36/37**. Inspect the UDP endpoints and WireGuard sender/receiver indices in the packet details. Compare them with the [saved case](../results/ubuntu-active-20261030-223825/case.json) and TSV. Explicit port decoding selects this lab's dissector; agreement does not establish sender authentication or independently validate our MAC1 calculation. [Wireshark field reference](https://www.wireshark.org/docs/dfref/w/wg.html), [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html).

## 2. Compare saved journals with native journalctl

The helper runs native `journalctl` against the **extracted copies**, not the running machine's current journal. It checks each of the 54 saved journal files, including `.journal~` backups, exports records through the native reader, compares module-load timestamps with the tool, and hashes each input before/after. It saves verification failures and discrepancies for review.

Open your own PowerShell terminal and enter WSL:

```powershell
wsl --list --verbose
wsl
```

If the default distribution is not Ubuntu, choose the Ubuntu distribution name from the list with `wsl -d '<name>'` instead. Inside WSL Ubuntu:

```bash
cd '/mnt/c/path/to/Topik-dalam-Forensik-Digital'
command -v python3 journalctl e2fsck dumpe2fs losetup
python3 scripts/validate-native-linux.py --project . --journals
```

If a required command is missing, the helper stops and names it. Ubuntu packages supplying these tools are `python3`, `systemd`, `e2fsprogs`, and `util-linux`; install only the missing prerequisites through your normal Ubuntu package workflow. Reading saved journal files does not require enabling a running systemd journal service in WSL.

Outputs go to a new `results/native-validation-<UTC timestamp>/` folder visible from Windows too. Review `native-comparison.json`:

- Every journal's `hash_unchanged` should be `true`.
- `module_timestamps_match` should be `true`; inspect missing/additional timestamps if it is not.
- Compare `native_entry_total` with `custom_entry_total` (65,659). A difference is a finding to investigate; native indexed reading and custom linear scanning can differ for damaged/orphaned entries.
- Inspect every nonzero `verify.exit_code`, `export_exit_code`, and `non_json_lines`. Command completion alone does not mean validation passed.

To inspect the current system journal manually from that same WSL project folder:

```bash
journal_file='vm-data/disk-extract/ubuntu-offline-20261030-155319/var/log/journal/825a90c416e44700920474daac55bf6d/system.journal'
journalctl --file="$journal_file" --verify --no-pager
journalctl --file="$journal_file" --utc --no-pager -o short-iso-precise --grep='wireguard|wg-quick'
```

The module-load event should be at `2026-10-30T15:25:59.243120Z`. The related copyright line is context, not another connection event. [systemd's journalctl reference source](https://github.com/systemd/systemd/blob/main/man/journalctl.xml) documents `--file`, `--verify`, JSON output and filtering.

WSL is denied in the assistant's process. The user executed these native checks in their terminal and supplied the result folders on 3 November; both have now been reviewed. The commands above remain reproducibility instructions.

## 3. Investigate the filesystem warning with e2fsprogs

The old working image was removed during storage cleanup. Rebuild it only for this step: it needs approximately **18 GiB physical space** and appears as about 122 GiB because it is sparse. Allow at least 22 GiB free. Your retained VDI is opened read only by the materializer.

From Windows PowerShell in the project folder:

```powershell
python '.\scripts\materialize_root_lv.py' '.\vm-data\disk-images\ubuntu-offline-20261030-155319.vdi' '.\vm-data\disk-images\ubuntu-offline-20261030-155319-root-lv.img'
```

If that exact working image already exists, use it rather than overwriting it. Keep it unmounted. Then, in WSL Ubuntu, from the same project folder used above:

```bash
python3 scripts/validate-native-linux.py --project . --filesystem
```

The helper checks the expected regular image, its size and ext signature, and checks for a loop-device association before running:

```text
dumpe2fs -h <derived-root-lv.img>
e2fsck -f -n <derived-root-lv.img>
```

It saves a new results folder containing `dumpe2fs-header.txt`, `e2fsck-read-only.txt`, `e2fsck-version.txt`, and `native-comparison.json`. `-f` forces the check and `-n` opens read only and declines repairs. Keep the image unmounted; do not replace `-n` with repair options. [Official e2fsck manual source](https://github.com/tytso/e2fsprogs/blob/master/e2fsck/e2fsck.8.in).

Interpret the saved `filesystem.check.exit_code` with the log; codes are bit flags:

| Code | Meaning for review |
| --- | --- |
| 0 | No errors reported by this check |
| 4 | Filesystem errors left uncorrected |
| 8 | Operational failure; this does not establish filesystem corruption |
| 16 | Usage/syntax failure |

Other flags and combinations must also be retained. Because `-n` skips journal replay, pending transactions can produce apparent inconsistencies. An unsupported feature can indicate an older e2fsprogs reader. A native error therefore needs interpretation; do not automatically conclude the VDI is corrupt or that 7-Zip's warning is harmless.

This checks filesystem consistency through a native reader. It does **not** independently validate the VDI-to-LV materializer or every 7-Zip-extracted file. The existing 132 sampled mapping checks and 65 matching bundle files cover narrower claims. If the native check disagrees, independent conversion/extraction through another reader is the next investigation step.

After the logs have been reviewed, the temporary `*-root-lv.img` can be removed again to return to the compact evidence set. Keep its small derivation manifest and the validation logs; retain the latest `.vdi` and `.elf` originals.

## Read-only follow-up for the affected inodes

The native checks identified inode 657894 and orphan-list inodes. The existing 7-Zip listing associates 657894 with `/var/log/syslog`; verify that association natively using the already rebuilt working image. In WSL, from the same project folder:

```bash
python3 scripts/validate-native-linux.py --project . --inodes
```

This runs `debugfs` metadata-only `ncheck` and `stat` requests for the six reported inodes, without `-w`, journal replay, repairs or file-content dumps. Native `debugfs` defaults to read-only without `-w`. [Official manual](https://github.com/tytso/e2fsprogs/blob/master/debugfs/debugfs.8.in). It saves `inode-paths.txt`, one `inode-*-stat.txt` per inode, the native version and a JSON command record in a new result folder. `diagnostics_collected` means logs were collected; inode resolution still needs review. Keep the derived image until this follow-up has been interpreted.

## What to send back

Send the `Native validation logs: ...` folder paths from the journal and filesystem commands, or their errors. The files are already in the shared project folder, so no screenshots or large evidence transfers are needed. We can then decide which validation gates pass and record unresolved differences without changing the evidence.
