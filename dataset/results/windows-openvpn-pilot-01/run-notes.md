# Windows OpenVPN Connect service pilot

Windows 11 Home build 26300 ran OpenVPN Connect 3.9.0.5008 from the restored `windows11-clean-baseline-20261123` snapshot. The host-only adapter used `192.168.56.106/24`. The Ubuntu peer U24 listened at `192.168.56.105:1194/UDP`. The pilot used the OpenVPN Connect connector daemon and a lab client certificate. This matches the earlier WireGuard pilot’s use of a Windows service for its tunnel. [Windows baseline](baseline.json), [peer preflight](../windows-openvpn-preflight-20261126/peer-preflight.json), and [OpenVPN Connect service mode](https://openvpn.net/connect-docs/tutorials/windows-connect-service-daemon-mode/)

## Live artifacts

| Evidence file | Native location or method | Contents and finding |
| --- | --- | --- |
| [`installer.json`](installer.json) | Signed OpenVPN Connect MSI and `C:\Program Files\OpenVPN Connect\ovpnconnector.exe` | The installer matched the publisher’s SHA-256, had a valid OpenVPN Inc. Authenticode signature, and returned exit code `0`. The JSON records the installed connector binary’s hash. |
| [`service-config.json`](service-config.json) | `C:\Program Files\OpenVPN Connect\ovpnconnector.cfg` and the Windows service inventory | The configuration points to the profile and log, selects UDP, and records DCO disabled and the preferred security level. The service was registered as `OVPNConnectorService` under LocalSystem with automatic startup. |
| [`active-live/state.json`](active-live/state.json) | Live Windows service, interface, and file inspection | The connector was running and held tunnel address `10.240.0.2`. The 2,471-byte profile at `C:\ProgramData\OpenVpnForensicsPilot-01\windows-openvpn-pilot-01.ovpn` matched the SHA-256 recorded on U24. The service profile includes an inline lab certificate, private key, CA certificate, and `tls-crypt` material. The record retains the path and hash. |
| [`active-live/ovpnconnector.log`](active-live/ovpnconnector.log) | `C:\ProgramData\OpenVpnForensicsPilot-01\ovpnconnector.log` | OpenVPN core 3.11.3 verified the lab server certificate and negotiated TLS 1.3 for the control channel and AES-256-GCM for the data channel. The connected event identifies UDP port 1194 and the `10.240.0.2` tunnel address. |
| [`active-live/adapters.json`](active-live/adapters.json) and [`routes.json`](active-live/routes.json) | `Get-NetAdapter` and `Get-NetRoute` | TAP-Windows Adapter V9 for OpenVPN Connect, interface index 14 and driver 9.27.0.0, was up with the tunnel route. The installed DCO adapter, driver 1.3.3.0, was disconnected. |
| [`active-live/system-service-events.json`](active-live/system-service-events.json) | Windows System log, Service Control Manager | Event 7045 records installation of the connector, helper, agent, and TAP driver services. The [`Application log query`](active-live/connector-events.json) returned an empty event list for the connector provider in this window. |
| [`workload-active/client-workload.json`](workload-active/client-workload.json) and [`workload.bin`](workload-active/workload.bin) | Client HTTP and DNS through `10.240.0.1` | The client received 1,024 bytes with SHA-256 `785b0751fc2c53dc14a4ce3d800e69ef9ce1009eb327ccf458afe09c242c26c9`. Its DNS A query for `pilot.test` returned `10.240.0.1`. |

The [active manifest](active-live/manifest.json) lists 11 files. Each received file matched the guest’s size and SHA-256. Application attribution uses the fixed payload hash, DNS name and answer, and the peer-observed source tunnel address. Initial clock comparisons showed a discrepancy of several seconds, and the samples were taken after the workload. This pilot has no subsecond cross-VM timing qualification. [Clock samples](clock-active.json)

## Network capture and peer witness

| Evidence file | Method | Contents and finding |
| --- | --- | --- |
| [`outer-through-reboot-request.pcap`](outer-through-reboot-request.pcap) and [`packet listing`](outer-through-reboot-request.tsv) | U24 `tcpdump` on `enp0s8`, filtered to UDP/1194 between the two guests | The verified interim copy contains 148 OpenVPN packets. These include one client reset, one server reset, ten control packets, five acknowledgments, and 131 version-2 data packets. The outer capture exposes protocol metadata. The endpoint logs and witness establish the HTTP and DNS contents. |
| [`service-through-reboot-request.log`](service-through-reboot-request.log) | U24 OpenVPN service journal in UTC | The server authenticated `windows-openvpn-pilot-01-client`, assigned `10.240.0.2`, recorded AES-256-GCM, and received the client exit notification at service stop. |
| [`peer-witness/active-events.jsonl`](peer-witness/active-events.jsonl) | Independent HTTP and DNS listener bound to the server tunnel address | `10.240.0.2` requested `/workload.bin` over HTTP and `pilot.test` over DNS. The served 1,024-byte payload hash and the DNS answer agree with the Windows workload record. [Witness provenance](peer-witness/active-events-verification.json) |

The [`checksum list`](pre-recovery.sha256) matches the received interim PCAP, peer journal, and capture-start record. The peer capture remained active during Windows recovery.

The [complete outer capture](outer.pcap) contains 475 OpenVPN packets and three exchanges with paired client and server reset frames. The first exchange begins at frame 1, the exchange after the power cycle at frame 149, and a later reconnect at frame 228. The final server journal records a successful connection on all three client UDP ports. The [outer packet listing](outer-openvpn-packets.tsv), [capture summary](pcap-summary.json), [server journal](peer-openvpn-journal.log), and [receive-side hash list](peer-capture.sha256) preserve those qualifiers and locators.

## Stop and recovery checkpoints

| Checkpoint | Observation | Evidence files |
| --- | --- | --- |
| Service stopped | After 60 seconds the connector was `Stopped` with automatic startup still configured. The recorded tunnel IPv4 address was absent. The native profile and diagnostic log remained and the profile hash matched the active view. | [`Stop action`](stop-action.json), [`stopped state`](stopped-live/state.json), [`stopped manifest`](stopped-live/manifest.json) |
| Reboot attempt | The guest accepted the standard shutdown-and-restart command. The VirtualBox console then showed a black screen, SSH could not complete its banner exchange, and the host log recorded a guest-heartbeat timeout. The operator powered off the same branch and started it again. | [`Reboot request`](reboot-action.json), [`VirtualBox recovery`](reboot-recovery.json) |
| After power-cycle recovery | Windows reported a different boot time of `2026-11-27T03:42:15.5000000Z`. The automatic connector was running and `10.240.0.2` was back on the tunnel interface. U24 recorded a fresh authenticated session. The second Windows workload again received the 1,024-byte HTTP payload and the expected DNS answer. | [`Recovered state`](rebooted-live/state.json), [`recovered log`](rebooted-live/ovpnconnector.log), [`second workload`](workload-rebooted/client-workload.json), [`peer witness records`](peer-witness/events.jsonl) |

The three guest manifests cover 33 files. The client and peer records passed all 16 live and witness checks. This pilot demonstrates automatic reconnect after a power cycle. The stalled reboot remains part of the run record. [Verification](live-verification.json)

## Post-mortem disk

After a normal shutdown, the VirtualBox host log showed `PoweredOff`. The reader hashed the base VDI and current differencing VDI, verified the GPT checksums, opened the BitLocker volume with its recorded clear protector, and read selected allocated NTFS paths without mounting the guest filesystem. The post-mortem source was the powered-off current disk attachment. A later check verified that `windows-openvpn-pilot-01-post` contains the same two VDIs by UUID, size, and SHA-256. [Shutdown confirmation](shutdown-confirmed.json), [original disk chain](disk-chain.json), [offline inventory](offline-windows-artifacts.json), [saved snapshot chain](post-run-snapshot-chain.json), and [snapshot verification](post-run-snapshot-verification.json)

| Native Windows path | Size | Contents and finding |
| --- | ---: | --- |
| `C:\ProgramData\OpenVpnForensicsPilot-01\windows-openvpn-pilot-01.ovpn` | 2,471 bytes | The profile remained readable in the allocated disk view and matched the live SHA-256. It contains the lab server address and UDP port, tunnel and cipher directives, certificate and key blocks, and `tls-crypt` material. The report records the block names and selected non-secret directives. |
| `C:\ProgramData\OpenVpnForensicsPilot-01\ovpnconnector.log` | 10,352 bytes | The persisted log records three connected events, one disconnected event, and three AES-256-GCM data-channel observations. |
| `C:\Program Files\OpenVPN Connect\ovpnconnector.cfg` | 460 bytes | The settings retained UDP, the preferred security level, and disabled DCO. The file still contained `is_running=Y` after power-off, so that field reflects a stored value at this checkpoint. |
| `C:\Program Files\OpenVPN Connect\ovpnconnector.exe` and `OpenVPNConnect.exe` | 6,773,384 and 210,977,416 bytes | Both installed binaries persisted. The offline connector hash matched the hash measured immediately after installation. The `system_profiles` directory was present with an empty directory listing. |
| `C:\Windows\System32\drivers\tap_ovpnconnect.sys` | 41,112 bytes | The installed TAP driver persisted in the Windows driver directory. |
| `C:\Windows\System32\config\SYSTEM`, `C:\Windows\System32\winevt\Logs\System.evtx`, and `C:\Windows\System32\winevt\Logs\Application.evtx` | 12,845,056, 1,118,208, and 1,118,208 bytes | The offline inventory records the registry hive and both event-log files and their hashes. Service Control Manager events were decoded in the live collection above. |

## Memory capture and inner traffic

The [inner ICMP capture](inner-memory-icmp.pcap) was made on U24’s `ovpnwinpilot` tunnel interface during the recovered Windows session. It contains 105 echo requests and 105 matching replies. Windows recorded 105 successful probes. Both peer capture logs reported zero kernel drops. The inner packets were observed after normal endpoint decryption on the peer. A separate follow-up used a Windows RAM core from the saved branch to authenticate and decrypt all 31 peer-to-Windows packets in its own capture. [Inner packet listing](inner-icmp-packets.tsv), [Windows probe record](memory-icmp-probe.jsonl), and [memory follow-up](../windows-openvpn-pilot-01-memory/run-notes.md)

## Comparison with Windows WireGuard

| Finding | WireGuard service pilot | OpenVPN Connect service pilot |
| --- | --- | --- |
| Active tunnel | Running `WireGuardTunnel$wg-winpilot-01`, a WireGuard adapter, and endpoint and peer workload observations. | Running `OVPNConnectorService`, a TAP adapter, and endpoint and peer workload observations. The connector and server logs recorded the negotiated cipher. |
| Profile | The original service used a restricted `.conf`. A separate manager import created and successfully loaded a `.conf.dpapi` file. | The connector was configured to load a restricted `.ovpn` file with inline credentials. Desktop profile import was outside this run’s scope. |
| Service stop | Service and configuration persisted while the peer route and tunnel address disappeared from the live view. | Service and configuration persisted while the tunnel address disappeared from the live view. |
| Recovery | After operator intervention the automatic service restarted. The recorded WireGuard handshake timestamp was `0` in that checkpoint. | After operator intervention, the automatic service started, U24 recorded a fresh connection, and both application requests succeeded again. |

[Windows WireGuard service findings](../windows-wireguard-pilot-01/run-notes.md) and [protected profile follow-up](../windows-wireguard-dpapi-pilot-01/run-notes.md)
