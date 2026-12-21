# Windows 11 baseline acquisition

## Status

Baseline live collection completed on 23 November 2026. No VPN client was installed or started during this collection. After the live collection and normal shutdown, a powered-off VirtualBox snapshot named `windows11-clean-baseline-20261123` was created; its UUID and observed disk chain are recorded in [`virtualbox-snapshot.json`](virtualbox-snapshot.json). The VM was subsequently started from that snapshot. The snapshot metadata is present, but its VDI contents have not been hashed.

## Target

| Field | Observed value |
| --- | --- |
| Hostname | `win11-vm` |
| OS | Microsoft Windows 11 Home, 64-bit |
| Version / build | `10.0.26300` / `26300` |
| Account | `win11-vm\vboxuser` |
| Token | Administrators group enabled; high integrity |
| Access route | SSH forwarded to `localhost:2222` |
| Baseline snapshot | `windows11-clean-baseline-20261123` (`c9da4e02-6882-4277-b607-92ea782ab8fe`) |
| Collection window | `2026-11-23T02:17:17.5864612Z` to `2026-11-23T02:17:24.2169333Z` |
| RAM acquisition | Not requested; no WinPmem tool was verified |

## Acquired files

Files are stored under [`vm-data/windows-live-baseline-20261123`](../../vm-data/windows-live-baseline-20261123/).

| File | Bytes | SHA-256 | Description |
| --- | ---: | --- | --- |
| `os.json` | 200 | `a269eb10ff1d9f525938c59cc60a3dd65d610357ecf74b3e043ddcbeb5d2e4f2` | Windows edition, version, architecture, build and boot time. |
| `interface-addresses.json` | 1,501 | `5fe2413228deadcb7a8070332a84527fbd8dd9f7206327de3daea96dbd81b217` | Interface addresses and state at baseline. |
| `routes.json` | 4,657 | `4a66019bdc96af25020a38616826c5abb40dfedfc1a1c5245d3bcf169dc6fbd7` | IPv4/IPv6 route table collected at baseline. |
| `eventlogs/Application.evtx` | 1,118,208 | `6d3ca2595da387d684ec9afd1d66094457880114eb2de473526ef80fed8bf27c` | Raw Windows Application event log export. |
| `eventlogs/System.evtx` | 1,118,208 | `52b817b9c04042dfcd8c87fc0846379bae58f6d75573b9a6e9a5431f3fb18192` | Raw Windows System event log export. |
| `manifest.json` | 1,849 | `ff10de1466ba66891db7564b9a3bbadc17fa3cf0f551bd2c8c2d7b0c62a72223` | Acquisition times, per-file sizes/hashes, memory status and warnings. |

The five files listed in the acquisition manifest were copied and SHA-256 verified against it (5/5 matched). The manifest itself was separately hashed after transfer. Total bundle size is 2,244,623 bytes (2.14 MiB).

After transfer, the temporary collector and guest-side output directory under `C:\Users\vboxuser` were removed. The local acquired bundle above is retained. The VM was then shut down normally to prepare for a powered-off baseline snapshot.

## Findings and limitations

- WireGuard for Windows was not found in `C:\Program Files\WireGuard`; its configuration directory was also absent or inaccessible. This establishes the collector's observed baseline only, not absence from every possible path or deleted space.
- The collector exported System and Application event logs, interface addresses and routes. It did not collect RAM, a disk image, a VM snapshot, or a packet capture.
- No Proton VPN, Tailscale or OpenVPN client state was examined in this baseline.
- Live collection changes guest state. The VirtualBox configuration attaches the base VDI to the baseline snapshot and a child VDI to the running VM.

## Next checkpoint

After the snapshot, Adapter 2 joined the host-only lab network and obtained `192.168.56.104/24` via DHCP. It reached the host at `192.168.56.1`. The WireGuard pilot used this interface to reach the replacement Ubuntu peer `U24` at `192.168.56.105`. [Pilot record](../windows-wireguard-pilot-01/run-notes.md)
