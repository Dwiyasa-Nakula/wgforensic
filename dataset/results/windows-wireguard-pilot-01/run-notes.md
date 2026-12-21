# Windows WireGuard pilot 01

The installation, active tunnel, stopped service, and post-reboot live checkpoints are complete. The Windows guest used the pre-client snapshot `windows11-clean-baseline-20261123` with Adapter 2 added after the snapshot. DHCP assigned `192.168.56.104/24` to the Windows host-only adapter. See the [baseline snapshot record](../windows-multi-vpn-baseline-20261123/virtualbox-snapshot.json).

| Evidence | Finding |
| --- | --- |
| [`installer.json`](installer.json) | WireGuard 1.1.1 AMD64. Windows verified a valid Authenticode signature from WireGuard LLC. The record contains the source URL, installer and executable SHA-256, and MSI exit code `0`. The service inventory was empty after installation with `DO_NOT_LAUNCH=1`. |
| [`msiexec.log`](msiexec.log) and [`Application.evtx`](installed-live/eventlogs/Application.evtx) | The MSI log records success. Application events from `MsiInstaller` include ID `11707` at `03:33:03.4961377Z` and ID `1033` at `03:33:03.4974839Z` with product version `1.1.1` and status `0`. |
| [`installed-live/manifest.json`](installed-live/manifest.json) | All six listed files matched their recorded sizes and SHA-256 after transfer. The files cover OS, addresses, routes, Application and System event logs, and an empty diagnostic export. `wireguard /dumplog` returned `1` because `Data\log.bin` was missing. The configurations directory was absent or inaccessible in this view. |
| [`host-only-preflight.pcapng`](host-only-preflight.pcapng) and [`host-only-preflight-ping.txt`](host-only-preflight-ping.txt) | The host capture contains two ICMP echo requests from `192.168.56.104` to `192.168.56.1` and their two replies. The Windows guest received no replies from `192.168.56.20` and showed no ARP entry for that address on an earlier check. This capture covers the connectivity preflight. |

## Tunnel and stop checkpoints

The replacement peer `U24` reported hostname `ubuntu2204`, Ubuntu 24.04 LTS, and kernel `6.8.0-31-generic`. It used its verified DHCP address `192.168.56.105/24` on `enp0s8`. Its SSH management port was `2223`. The peer and client used fresh WireGuard identities. The Windows tunnel was a service installed from an ACL-restricted `.conf` file. This pilot covered the service installation path. [Peer activation](peer-activation.json) and [Windows public identity](client-public-identity.json)

| Evidence | Finding |
| --- | --- |
| [`active-live/manifest.json`](active-live/manifest.json) and [`client-tunnel-state.json`](client-tunnel-state.json) | Seven files verified after transfer. `services.json` identifies the running `WireGuardTunnel$wg-winpilot-01` service and its `Auto` start mode. `interface-addresses.json` shows `10.239.0.1`. `routes.json` shows `10.239.0.2/32` on that interface. `diagnostic-log.txt` records tunnel startup and the handshake. `System.evtx` contains Service Control Manager event `7045` for tunnel service installation. |
| [`client-workload.json`](client-workload/client-workload.json) and [`peer-witness`](peer-witness/wg-peer-windows-wireguard-pilot-01/summary.json) | Windows received 1,024 HTTP bytes and the DNS answer `10.239.0.2` for `pilot.test`. The independent Ubuntu witness recorded one HTTP GET and one DNS query from `10.239.0.1`. The HTTP payload hashes agree. All seven files listed in the peer witness manifest matched their hashes. |
| [`outer.pcap`](outer.pcap), [`packet listing`](outer-wireguard-packets.tsv), and [`peer-capture.log`](peer-capture.log) | A capture on the Ubuntu host-only interface recorded 15 WireGuard packets with zero kernel drops. The receiving copy matches the peer SHA-256. TShark identifies one handshake initiation, one handshake response, and 13 transport packets. Application activity is corroborated by the client endpoint and peer witness. |
| [`stopped-live/manifest.json`](stopped-live/manifest.json) and [`client-stop.json`](client-stop.json) | Seven files verified after transfer. The service remained installed in `Stopped` state with `Auto` start mode. The tunnel interface and its peer route were absent in this view. |

The stop collector called a 60-second sleep. The Windows UTC stamps span about 41.4 seconds from stop confirmation to observation, and the active Windows and Ubuntu timestamps also differ by several seconds. Use those times for their source context. Cross-source subsecond timing and the exact stop observation duration are unqualified for this pilot.

The live evidence bundles contain the service inventory and diagnostic export. The profile findings are in the offline section below. RAM was acquired in a separate follow-up. [Windows memory follow-up](../windows-wireguard-memory-20261126-011914/run-notes.md)

## Reboot checkpoint

SSH command sessions timed out after the first reboot. The operator restarted the VM again, which restored SSH access. The checkpoint records that later boot at `2026-11-23T17:05:54.500Z`, with collection at approximately `2026-11-23T17:13:40Z`. The tunnel service was `Running` in `Auto` start mode, and the `wg-winpilot-01` adapter was up with `10.239.0.1`. The latest handshake timestamp was `0`. The peer capture covers the earlier active and stop checkpoints. All seven reboot files matched the guest manifest after transfer. [Checkpoint state](client-reboot.json), [live manifest](rebooted-live/manifest.json), and [verification](verification.json)

## Post-run snapshot and offline inspection

VirtualBox confirmed a normal shutdown after acquisition. The `windows-wireguard-pilot-01-post` snapshot (`662fe203-3aaf-46e7-a3e8-8e9486a36bf2`) attaches the expected 31.04 GiB base VDI and 19.96 GiB differencing VDI. Snapshot creation changed the differencing VDI file's write timestamp. A fresh SHA-256 matched the powered-off measurement. The base VDI retained its measured size and write time. The chain reader independently accepted both VDI header UUIDs and the parent relationship. [Powered-off measurement](powered-off-source-chain.json) and [snapshot disk chain](disk-chain.json)

Read-only inspection validated the primary GPT header and partition table checksums. The 78.60 GiB Microsoft basic-data partition, at byte offset `554696704`, has the BitLocker `-FVE-FS-` signature. All three metadata copies list a clear protector and show no recovery-password protector. The live guest separately reported XTS-AES 128, `Used Space Only Encrypted`, `Protection Off`, and `Unlocked`. Microsoft documents this clear-protector state for device encryption before activation. [Offline partition inventory](offline-partition-inventory.json), [snapshot BitLocker metadata](offline-bitlocker-metadata.json), [live BitLocker status](live-bitlocker-status.txt), and [Microsoft device encryption documentation](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/)

Dissect FVE 4.6 opened the volume using its clear protector, and Dissect NTFS 3.16 read allocated files directly through the VDI chain. The reader recorded seven files and one missing path. The service profile was inspected in memory, and its private key value was omitted from the evidence records. [File inventory and hashes](offline-windows-artifacts.json) and [selected contents](offline-artifact-review.json)

| Snapshot path | Finding |
| --- | --- |
| `C:\Program Files\WireGuard\wireguard.exe` and `C:\Program Files\WireGuard\wg.exe` | The Windows client and command-line utility persisted. The client executable's SHA-256 matches the installation record. |
| `C:\Program Files\WireGuard\Data\log.bin` | The diagnostic ring contains 63 populated records. Selected tunnel records show startup, handshake initiation and response, startup after reboot, and shutdown. [WireGuard 1.1.1 ring format](https://git.zx2c4.com/wireguard-windows/tree/ringlogger/ringlogger.go?h=v1.1.1&id=045b6060d57667deaf07b8f0cd32241ed8760916) |
| `C:\Program Files\WireGuard\Data\Configurations` | This directory was absent in the allocated snapshot view. The pilot used a service profile at the separate path below. |
| `C:\ProgramData\WG-Forensics-Pilot-01\tunnel-identity\wg-winpilot-01.conf` | The service profile contains tunnel address `10.239.0.1/32`, allowed IP `10.239.0.2/32`, endpoint `192.168.56.105:51820`, and a populated `PrivateKey` field. |
| `C:\Windows\System32\winevt\Logs\Application.evtx` | MsiInstaller events `11707` and `1033` document installation. Provider, event ID, record ID and timestamp matched the live export for both records. |
| `C:\Windows\System32\winevt\Logs\System.evtx` | Service Control Manager event `7045` documents tunnel service creation. Its provider, event ID, record ID and timestamp matched the live export. |
| `C:\Windows\System32\config\SYSTEM` | The registry hive was present and hashed. Individual registry keys remain unexamined. |
