# Windows WireGuard memory follow-up

The collection session restarted the Windows pilot tunnel, sent synthetic ICMP traffic to `10.239.0.2`, and captured the matching outer WireGuard flow on `U24`. The host Windows account ran the VirtualBox ELF core command while the tunnel traffic was active. This split used the existing guest SSH credentials in the collection session and the host account for VirtualBox management.

| Evidence | Result |
| --- | --- |
| `vm-data/windows-wireguard-memory-20261126-011914/windows-vmcore.elf` | 6,606,241,900 bytes (6.15 GiB). The recomputed SHA-256 matches the acquisition manifest. The core header identifies an ELF64 little-endian core. [Manifest](../../vm-data/windows-wireguard-memory-20261126-011914/manifest.json) and [verification](core-verification.json) |
| `outer.pcap` | The received file matches the U24 SHA-256. TShark identified 182 WireGuard packets, including 4 initiations, 3 responses, and 175 transport packets. The nominal peer timestamps span the host's dump interval of `01:20:03.778Z` to `01:20:29.546Z`. [Capture](outer.pcap) and [packet listing](outer-wireguard-packets.tsv) |
| `memory-observations.json` | The exact ASCII strings for the pilot tunnel name, peer endpoint, and known peer public key were found in the file-backed guest-memory segments. The known client public key text had no exact ASCII match. [Observations](memory-observations.json) |

The timestamp comparison has no subsecond qualification. The clock sample was taken after the capture. The string scan establishes that these bytes were present in guest memory. It cannot assign them to a specific process or session. [Verification](verification.json)

The peer capture contains three matched initiation and response pairs. Two pairs have transport packets associated by direction and receiver index. Both carry transport packets during the nominal dump window, with 3 for the first pair and 1 for the third. These packet metadata associations provide two candidates for a Windows memory analysis. [Packet session inventory](packet-session-inventory.json)

## Windows transport validation

The installed client's diagnostic log identifies WireGuardNT 1.1. The read-only search used the recorded packet indices and the upstream driver source as a guide to candidate locations in the ELF guest-memory ranges. The first pass used eight-byte file alignment and produced no authenticated packets. The second pass examined all alignments in the same bounded neighborhoods and obtained two directional keys for the first session. PyCryptodome and the independent project AEAD implementation agreed on the first authenticated packet in each direction. No key bytes or plaintext were exported. [WireGuardNT keypair reference](https://git.zx2c4.com/wireguard-nt/tree/driver/noise.h), [initial aligned pass](windows-transport-validation-aligned.json), and [byte-aligned validation](windows-transport-validation.json)

| Handshake frames | Authenticated transport | Inner validation |
| --- | --- | --- |
| `1` and `2` | 62 of 62 packets, with 32 from Windows and 30 from Ubuntu | 30 paired ICMP echo requests and replies matched the expected tunnel addresses, echo data, and IPv4 and ICMP checksums. Two additional Windows packets were authenticated empty keepalives. |
| `68` and `69` | 0 of 113 packets in the search | The bounded search did not find a candidate that authenticated this session. |

## Subsequent report plaintext export (16 December 2026 UTC)

A separate derived export was created after the original run. The read-only validator rechecked the saved VM core and PCAP against their recorded SHA-256 values, repeated the bounded session-key search, authenticated the first session's transport packets, and required its recomputed findings to match `windows-transport-validation.json`. Candidate session keys remained in process memory.

- `windows-decrypted-plaintext.json` contains the full decrypted inner packet bytes as hex for the 62 authenticated frames: 60 IPv4/ICMP packets and two empty keepalives. For ICMP packets it also lists the decoded tunnel addresses, echo type, identifier and sequence, ICMP data in hex and printable ASCII, and checksum results.
- `windows-decrypted-plaintext.md` presents the same ICMP content in a report-ready table.
- The packets are from the controlled synthetic ping workload. All 30 echo requests and 30 replies have valid IPv4 and ICMP checksums. The second session remains a bounded negative result and has no plaintext export.
- JSON SHA-256: `8d6fd3a7638abadfe8156735fb0f3ed7aceee20ba55a000cd81b75c71b178074`.
- Markdown SHA-256: `34026e89f0cdf7ad70d16713b241eedb60947d28863c5d058c0e52a374db37d7`.

The earlier statement above that no plaintext was exported describes the original validation run; this section records the later derived export. The export contains controlled lab plaintext and should remain with the restricted research evidence.
