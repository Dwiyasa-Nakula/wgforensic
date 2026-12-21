# Windows Tailscale pilot

## Installation checkpoint

Win11-VM started from `windows11-clean-baseline-20261123`. The Windows baseline reported no earlier VPN product service. The Tailscale 1.104.7 AMD64 installer matched the publisher's SHA-256, had a valid Authenticode signature from Tailscale Inc., and exited successfully. A separate Tailscale daemon on U24 uses the same client release and its own state directory and socket. [Windows baseline](baseline.json), [installer record](installer.json), and [Windows MSI documentation](https://tailscale.com/docs/install/windows/msi)

| Evidence file | Contents and finding |
| --- | --- |
| [`installed-live/service.json`](installed-live/service.json) | The Tailscale service ran as LocalSystem with automatic startup. Its executable path identifies `tailscaled.exe`. |
| [`installed-live/status.json`](installed-live/status.json) | The backend was `NeedsLogin`. The signed-out Windows guest did not have an assigned Tailscale address or a visible lab peer. |
| [`installed-live/network.json`](installed-live/network.json) | The selected Windows adapter, IP and route inventory, and UDP endpoints at the installed checkpoint. |
| [`installed-live/native-files.json`](installed-live/native-files.json) | Paths, lengths, hashes when available, and observed timestamps for native state and logs. The 2-byte files `C:\ProgramData\Tailscale\server-state.conf` and `audit-log.json` matched the SHA-256 of `{}`. The live collector could list several log files whose hashes were unavailable through the active file handles. |
| [`installed-live/state-file-metadata.json`](installed-live/state-file-metadata.json) | The structure-only query recognized the JSON container. Its pre-fix PowerShell field count treated an empty property array as one entry. The size and hash above establish the empty object. |
| [`installed-live/system-service-events.json`](installed-live/system-service-events.json) | Selected Service Control Manager events containing the Tailscale name, with Windows event IDs and record IDs. |

All six Windows records matched the [guest manifest](installed-live/manifest.json) after copying.

## Enrolled and stopped checkpoints

The active pilot used the vendor-packaged `tailscaled.service` on U24. Its Tailscale package was 1.104.7, and the `curl` package was present after the operator's install. Windows used `100.103.23.90`, and U24 used `100.69.83.46`. Both guests recognized the other node. Windows reported `WantRunning`, `CorpDNS`, and `RouteAll` as true at the active checkpoint. The test queried the peer's explicit tunnel address and custom DNS port. [U24 package and interface check](peer-check.txt), [Windows status](active-live/status.json), and [selected preferences](selected-preferences.json)

| Evidence files | Contents and finding |
| --- | --- |
| [`active-live/service.json`](active-live/service.json), [`active-live/network.json`](active-live/network.json) | The running automatic Tailscale service, its process and executable path, the active adapter and addresses, and Tailscale-associated routes and DNS settings. |
| [`active-live/status.json`](active-live/status.json), [`path-probe-before.txt`](path-probe-before.txt), [`path-probe-after.txt`](path-probe-after.txt) | Windows reported `192.168.56.105:41641` as the current U24 endpoint. All probes before and after the first workload reported that direct path. |
| [`workload-active/client-workload.json`](workload-active/client-workload.json), [`workload-hostonly/client-workload.json`](workload-hostonly/client-workload.json), [`peer-witness/events.jsonl`](peer-witness/events.jsonl) | Two HTTP downloads returned the same 1,024 bytes, with SHA-256 `785b0751fc2c53dc14a4ce3d800e69ef9ce1009eb327ccf458afe09c242c26c9`. Both requests for `pilot.test` returned `100.69.83.46`. U24 saw all four requests from the Windows tunnel address. |
| [`active-live/native-files.json`](active-live/native-files.json), [`stopped-live/native-files.json`](stopped-live/native-files.json), [`active-live/state-file-metadata.json`](active-live/state-file-metadata.json) | `C:\ProgramData\Tailscale\server-state.conf` grew from 2 to 2,540 bytes after sign-in. The active and stopped SHA-256 matched. The inspected JSON container had four properties, including `_machinekey` and `_profiles`. Values were kept in the guest. The active log whose hash was unavailable became readable after service stop. |
| [`stop-action.json`](stop-action.json), [`stopped-live/status.json`](stopped-live/status.json), [`stopped-live/network.json`](stopped-live/network.json) | The Tailscale service was stopped after the 60-second observation. The Tailscale adapter, addresses, and routes were absent from that live inventory. |

The three Windows live manifests covered 18 transferred files. All 19 live and capture checks passed. [Verification](verification.json)

## Network evidence

| Evidence file | Contents and finding |
| --- | --- |
| [`inner.pcap`](inner.pcap) | The capture on `tailscale0` contains 24 frames. The HTTP GET requests appear at frames `4` and `16`. The DNS queries appear at `11` and `23`, with responses at `12` and `24`. |
| [`outer-hostonly.pcap`](outer-hostonly.pcap), [`hostonly-udp.tsv`](hostonly-udp.tsv) | The `enp0s8` capture contains 89 UDP frames between `192.168.56.1` and `192.168.56.105`. Seventy-seven bear Tailscale's discovery header. Twelve carry WireGuard type-4 headers within the repeat workload witness window, defined using the U24 clock. [Tailscale discovery source](https://github.com/tailscale/tailscale/blob/main/disco/disco.go) and [WireGuard transport format](https://www.wireguard.com/protocol/) |
| [`outer.pcap`](outer.pcap), [`outer-filter.txt`](outer-filter.txt), [`daemon-https-sockets.txt`](daemon-https-sockets.txt) | The earlier `enp0s3` capture contains 643 frames under a filter covering the daemon's UDP port and observed HTTPS socket addresses. The direct data path used the host-only interface. |

The repeat path probes also reported `192.168.56.105:41641` before and after the workload. The peer reported zero kernel drops for each capture. The outer trace and path probes establish the direct route, and the inner trace and peer witness identify the application content. [Repeat probes before](path-probe-hostonly-before.txt), [repeat probes after](path-probe-hostonly-after.txt), [capture summary](capture-summary.json), and [peer transfer hashes](peer-capture.sha256)

## Post-mortem checkpoint

The operator powered off Win11-VM while Windows Update was taking a long time. VirtualBox recorded `Paused`, `Stopping`, and `PoweredOff`. The post-mortem checkpoint represents an **interrupted shutdown**. The NTFS volume information record reported NTFS 3.1 with flags `0x0000` and a clear dirty bit at acquisition. The evidence is a read-only view of selected allocated files on the powered-off disk. [Power-off record](shutdown-confirmed.json), [NTFS flag definition](https://github.com/torvalds/linux/blob/master/fs/ntfs3/ntfs.h), and [Microsoft's dirty-bit documentation](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-dirty)

The reader hashed both VDIs in the current attachment, verified the GPT checksums, and read the BitLocker volume with its clear protector. The base VDI matched the hash in the saved OpenVPN chain. The current Tailscale differencing VDI was 32.40 GiB. [VDI paths and hashes](disk-chain.json) and [offline artifact inventory](offline-windows-artifacts.json)

| Native Windows path | Offline contents and finding |
| --- | --- |
| `C:\ProgramData\Tailscale\server-state.conf` | The 2,540-byte JSON state file matched its stopped-live SHA-256. Four top-level properties persisted, including `_machinekey` and `_profiles`. The report records field names and hashes. |
| `C:\ProgramData\Tailscale\audit-log.json` | The 2-byte file matched the hash of the empty JSON object `{}`. |
| `C:\ProgramData\Tailscale\Logs\tailscale-service-20261127T173750-1795775870.txt`, `tailscale-service-20261129T213836-1795963116.txt`, and `tailscale-service-20261129T222049-1795965649.txt` | All three service-log hashes matched the stopped-live inventory. The files contain state-transition and networking diagnostics. The largest file was 63,441 bytes, with markers for `magicsock`, `wgengine`, IPN state changes, and DERP. The marker counts in the inventory are string occurrences. |
| `C:\ProgramData\Tailscale\tailscaled.log.conf`, `tailscaled.log1.txt`, and `tailscaled.log2.txt` | The daemon logging configuration and two log-buffer files persisted with sizes of 209, 0, and 498 bytes. |
| `C:\Users\vboxuser\AppData\Local\Tailscale` | The user-local directory contained `Avatars`, `tailscale-ipn.log.conf`, `tailscale-ipn.log1.txt`, and `tailscale-ipn.log2.txt`. The offline record lists the directory entries. |
| `C:\Program Files\Tailscale\tailscale.exe`, `tailscaled.exe`, and `tailscale-ipn.exe` | The CLI, daemon, and desktop client binaries persisted. The CLI hash matched the verified installation record. |
| `C:\Windows\System32\config\SYSTEM` and `C:\Windows\System32\winevt\Logs\System.evtx` | The system registry hive and Windows System event log persisted. The offline reader recorded their sizes and hashes. The live bundle provides the decoded Tailscale Service Control Manager events. |

All eight post-mortem checks passed. The hashed source is the current powered-off VDI chain. [Post-mortem verification](postmortem-verification.json)
