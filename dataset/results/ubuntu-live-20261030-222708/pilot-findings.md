# Ubuntu live-state and VM-memory acquisition pilot

This development acquisition is outside the planned 30-run lifecycle matrix. It validates copying and hashing live evidence. It has no matched active-tunnel PCAP and does not establish a clean negative control.

**Retention update:** The older memory core discussed here was removed during user-requested cleanup. Its manifest and these findings remain as historical records; [the cleanup log](../../docs/storage-cleanup.json) records execution. The newest retained core is the one linked to the [active pilot](../ubuntu-active-20261030-223825/pilot-findings.md).

## Provenance

- Live source: `/tmp/wg-live-20261030-222708` on `ubuntu@192.168.1.34`; recovered into [the preserved bundle](../../vm-data/preserved/wg-live-20261030-222708).
- The collector's start and end records both read `2026-10-30T15:27:17Z` (second resolution). All **24 file sizes and SHA-256 hashes** were independently checked against `manifest.json`; [verification.json](verification.json) records each result.
- The initial SCP attempt failed because the collector created a root-owned mode-700 directory. Copy-only recovery transferred ownership to `ubuntu` before SCP. The source files' ownership and ctime changed; content and modification times were preserved. The local [transfer record](../../vm-data/preserved/wg-live-20261030-222708/transfer.json) records the operation and transfer completion at `2026-10-30T15:35:45.8951245Z`.
- Guest runtime reports hostname `ubuntu2204`, x86-64, kernel `7.0.0-38-generic`. The hostname alone does not identify the distribution release.

## Observations

| Artifact | Observation | Interpretation |
| --- | --- | --- |
| `interface-addresses.json` | `enp0s3`: `192.168.1.34/24`; `enp0s8`: `10.0.3.15/24` | Local non-VPN adapter addresses. These do not establish a public address after NAT. |
| `routes.json` | IPv4 default via `192.168.1.1` on `enp0s3`, metric 100; second default via `10.0.3.2` on `enp0s8`, metric 101 | The lower-metric IPv4 default route prefers the bridged adapter in this snapshot. No packet source address beyond the VM was measured. |
| `journal-wireguard.txt` | Two kernel module messages, starting at `2026-10-30T11:25:59.243120-04:00` (`15:25:59.243120Z`) | WireGuard module loaded. This is insufficient to establish a tunnel connection or handshake. |
| `wireguard-links.txt`, `wg-interfaces.txt` | Empty; corresponding error files empty | No WireGuard interface observed in the default network namespace at collection time. |
| `wg-public-key.txt`, `wg-endpoints.txt`, `wg-latest-handshakes.txt`, `wg-transfer.txt` | Empty; corresponding error files empty | No public-key, peer, handshake, or transfer observation in that namespace. |
| `udp-sockets.txt` | DNS resolver, mDNS, and DHCP sockets | No WireGuard socket association was established from this listing. |

The old collector did not enumerate named network namespaces. The synthetic pilot creates its WireGuard interfaces in such namespaces, so the empty host-namespace results cannot exclude a tunnel elsewhere. The updated collector includes named namespaces containing WireGuard interfaces; it has not yet been validated on an active VM tunnel.

## Separate VM core

The [VM-core manifest](../../vm-data/vmcore-20261030-222645/manifest.json) records a running-guest capture from `2026-10-30T15:26:45.4702257Z` to `15:26:59.0989515Z`, with 4,096 MiB guest RAM. The ELF file is 4,317,911,596 bytes; its ELF magic and SHA-256 were checked locally. SHA-256: `46045877b03ae33289bf1f2523e0fd4b5b011c5a83ed24ce686bd0514209dad1`.

The live collection began approximately 18 seconds after core capture completed. They are separate observations, without evidence establishing an active tunnel at the core checkpoint. The live manifest's `memory_status: not_requested` refers to guest-side AVML only; the VirtualBox core was captured separately. No memory parser or key-recovery analysis has examined the ELF core.

## Next acquisition

Follow the [two-window procedure](../../docs/live-and-memory-acquisition.md): start a fresh synthetic network pilot with a 300-second hold, capture a new core when `MEMORY_CAPTURE_WINDOW_OPEN` appears, and run the updated live collector before the window closes. Preserve the pilot PCAP and ground truth along with both new acquisition bundles, then compare timestamps and namespace endpoints.
