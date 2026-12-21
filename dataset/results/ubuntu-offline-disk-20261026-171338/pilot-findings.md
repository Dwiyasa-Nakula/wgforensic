# Ubuntu offline VDI pilot: findings and limits

This is a **development pilot**, outside the planned 30-run Linux lifecycle matrix. The source VM had WireGuard installed but no persistent tunnel configured. The temporary tunnel and captures were created by the earlier network-namespace pilot.

**Retention update:** The user requested storage cleanup after the newer 30 October checkpoint was acquired. The old VDI and derived LV view described below were deleted; manifests, selected extracted files, and reports remain. [The cleanup log](../../docs/storage-cleanup.json) records execution. Use the [newest disk checkpoint](../ubuntu-offline-disk-20261030-155319/pilot-findings.md) for demonstrations and integrity checks. Deleted older originals cannot be independently rechecked from this workspace.

## Acquisition and provenance

- Source: `<DOWNLOADS>/Ubuntu_24.04_VB\Ubuntu_24.04_VB_LinuxVMImages.COM.vdi`, a dynamic VirtualBox VDI. VirtualBox 7.1.8 reported capacity 126,976 MiB and on-disk size 18,647 MiB. Its `.vbox` file points to this base VDI and lists no snapshots.
- The VM disk rejected an exclusive read while in use. After the user shut the guest down, [Acquire-UbuntuDisk.ps1](../../scripts/Acquire-UbuntuDisk.ps1) held an exclusive **read-only** handle and copied it to [the preserved VDI](../../vm-data/disk-images/ubuntu-offline-20261026-171338.vdi). The manifest records 19,552,796,672 bytes, acquisition from `2026-10-26T17:13:38Z` to `17:14:56Z`, and matching source/destination SHA-256 `2259ff131a4c4ed5a5d9d108c2092daf0d5bb63101ef783ca9cb49dcf864f621`. The guest shutdown method was not independently logged.
- The VDI contains GPT, an ext `/boot` partition, and an LVM2 physical volume. The LVM metadata describes a single linear root LV. [inspect_vdi.py](../../scripts/inspect_vdi.py) checked geometry; [materialize_root_lv.py](../../scripts/materialize_root_lv.py) produced a sparse **working view**, not another original. The working view has a 130,992,308,224-byte logical length and 17,905 written 1 MiB blocks.
- A deterministic spot check compared 132 separate 4 KiB ranges in the sparse LV view with the corresponding VDI logical offsets; no mismatches were found. This checks mapping samples, not every LV byte.
- 7-Zip 24.09 read the ext filesystem and extracted selected files into [disk-extract](../../vm-data/disk-extract/ubuntu-offline-20261026-171338). It reported `Headers Error` while also reporting that the selected files extracted successfully. The extracted active `system.journal` is marked uncleanly closed. These warnings limit claims of a complete filesystem or journal extraction.
- 7-Zip could not create the `/etc/os-release` symlink on this Windows host without the required privilege; the real `/usr/lib/os-release` file was extracted instead and identifies Ubuntu 24.04 LTS. Symlink extraction is therefore not validated by this pilot.

## What the disk and capture showed

The [case output](case.json) contains **17 findings**, 14 timeline entries, two public keys, one initiation/response correlation, and no tool warnings. Findings comprise six installation observations, one synthetic configuration observation under `/tmp`, three journal observations, six packet observations, and one timezone observation. The case PDF is [here](report.pdf).

The disk's APT/dpkg records show `wireguard-tools` installed. The local timezone file identifies `America/New_York`. The selected journal file covers 530 readable entries from `16:36:53Z` to `17:10:00Z` on 26 October; it includes a WireGuard kernel-module load record at `16:58:08Z`. The tool's keyword count is a **candidate count**, since a generic unrelated shutdown line was caught by the broad prefilter. That line initially produced a false tunnel-down finding; the classifier now requires WireGuard log context, and the case was regenerated. No persistent `/etc/wireguard/*.conf` entry appeared in the readable ext listing. The only configuration finding is the deliberately synthetic public-key file under `/tmp/wg-netlab-20261027-000106/evidence/`.

The extracted `traffic.pcap`, `ground-truth.json`, DNS event log, and synthetic config have SHA-256 hashes identical to the separately copied [preserved network pilot](../../vm-data/preserved/wg-netlab-20261027-000106). The first Ubuntu triage export's APT history and dpkg log are exact byte prefixes of the later disk copies; additional unattended upgrades occurred before acquisition. These checks support the selected-file extraction, but the pilot's ground truth was generated in the same VM namespace lab and is not a blind, external study label.

The capture has two initiation packets, one response, one keepalive, and 13 encrypted transport packets. Three `mac1` values match candidate recipient public keys; this is **not** proof of sender authentication. Endpoint runtime observations in the earlier pilot support the completed-handshake interpretation. The PCAP alone does not reveal the HTTP/DNS contents.

## Remaining work

This single disk checkpoint does not measure artifact persistence after disconnect, reboot, deletion, or uninstall, nor deleted-file recovery. An independent ext4/LVM reader or Linux read-only mount should validate the 7-Zip extraction warning before scoring. TShark, repeated controlled runs, negative controls, manual examiner timing, and a matched Windows case are still pending.
