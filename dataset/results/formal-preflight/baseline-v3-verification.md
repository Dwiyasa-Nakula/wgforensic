# Formal client baseline v3 verification

Reviewed 9 November 2026 from the [v3 record](baseline-v3.json), its [prepare](baseline-v3-20261109-115954/prepare.json) and [post-boot verify](baseline-v3-20261109-115954/verify.json) records, the [snapshot output](baseline-v3-20261109-115954/snapshot.txt), and read-only `WGCleanENV.vbox` inspection.

| Check | Result |
| --- | --- |
| Snapshot identity | `baseline-pre-wireguard-v3-frozen-apt`, UUID `d136ee20-41b8-4c48-98f7-f6700fb2500a`, exists in VM configuration as a child of v2. |
| Separate boot | Prepare and verify boot IDs differ; both reported kernel `6.8.0-31-generic`. |
| Package state | The two `/var/lib/dpkg/status` SHA-256 values match: `3d729ccf73ba8c5f2690f912cfa6fcc234a0e6bac867112899d2d2fb3572a188`. Both `dpkg --audit` outputs are empty with exit code `0`. |
| Automatic APT actions | Both effective `Update-Package-Lists` and `Unattended-Upgrade` values are `0`; `apt-daily.timer` and `apt-daily-upgrade.timer` are disabled/inactive after reboot, and their services are inactive. The freeze-file hash matches across boots. |
| Clean WireGuard baseline | `wireguard-tools` was not installed in either record. The guest preparation script also rejected a `wg` command, `/etc/wireguard`, or `wg0` before making changes. |
| Logging | `systemd-analyze cat-config` succeeded before and after reboot; no active `Storage=` assignment appears in the main file or listed drop-in. `ForwardToSyslog=yes` is the only listed active drop-in assignment. `/var/log/journal` existed with 33 then 36 journal files. This is observed persistent journal storage, not proof that every action is logged. |
| Discard | `lsblk -D` reported `DISC-MAX 0B` for the root LV and virtual `sda`. This is the guest's reported capability, not a guarantee about deleted-block recovery. |
| Provenance | The freeze-script SHA-256 and saved earlier host-preflight SHA-256 match their current files. The v3 snapshot command completed with its recorded UUID. |
| Disk ancestry | [v3-disk-chain.json](v3-disk-chain.json) hashes the base VDI, v2 differencing VDI, and v3 differencing VDI. Each formal post-run chain must retain these three ancestors with matching hashes. |

This baseline freezes **automatic** Ubuntu APT work on the disposable client. The deliberate `wireguard-tools` installation in positive scenarios remains an experimental action and must use a pinned version. The earlier v2 snapshot remains available. The separate `/boot` filesystem check and imported-image provenance are still open qualifications. A fresh host preflight against v3 and the final formal protocol are still required before any run is marked collected.
