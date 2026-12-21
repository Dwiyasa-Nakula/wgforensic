# Authenticated WireGuard inner plaintext

Derived from the saved Windows WireGuard VM memory core and outer PCAP. The validator rechecked both SHA-256 values, recovered candidate session keys in memory, authenticated each listed transport packet with ChaCha20-Poly1305, and matched the recomputed findings to the saved validation summary. Session keys were not written to either output.

- Authenticated packets exported: **62**
- VM core SHA-256: `3007803805581d1008bcde7bba9add9e72e40fb96ee86a6c7203a3425b40075f`
- PCAP SHA-256: `17c10440d899e536e603560826c97efab26f04831874fd96c14f255d97b468b5`
- Validation summary SHA-256: `358161255bde7dd33545ee52ab9a2359e68c37fed7e639b0e062ddeba0337031`
- Scope: synthetic ICMP echo traffic and authenticated empty keepalives from the first tested session.
- The second session had no authenticated candidates in the bounded search and contributes no plaintext here.

| PCAP frame | Direction (inner packet; outer for keepalive) | Plaintext type | ICMP ID | Sequence | ICMP data (hex / printable ASCII) | Checksum checks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 3 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 3 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 4 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 3 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 5 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 4 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 6 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 4 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 7 | 192.168.56.104 -> 192.168.56.105 | Empty keepalive | — | — | — | Authenticated |
| 8 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 5 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 9 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 5 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 10 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 6 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 11 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 6 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 12 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 7 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 13 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 7 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 14 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 8 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 15 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 8 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 16 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 9 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 17 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 9 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 18 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 10 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 19 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 10 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 20 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 11 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 21 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 11 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 22 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 12 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 23 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 12 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 24 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 13 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 25 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 13 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 26 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 14 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 27 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 14 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 28 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 15 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 29 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 15 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 30 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 16 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 31 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 16 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 32 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 17 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 33 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 17 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 34 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 18 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 35 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 18 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 36 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 19 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 37 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 19 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 38 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 20 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 39 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 20 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 40 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 21 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 41 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 21 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 42 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 22 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 43 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 22 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 44 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 23 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 45 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 23 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 46 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 24 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 47 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 24 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 48 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 25 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 49 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 25 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 50 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 26 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 51 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 26 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 52 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 27 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 53 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 27 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 54 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 28 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 55 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 28 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 56 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 29 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 57 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 29 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 58 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 30 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 59 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 30 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 60 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 31 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 61 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 31 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 64 | 192.168.56.104 -> 192.168.56.105 | Empty keepalive | — | — | — | Authenticated |
| 66 | 10.239.0.1 -> 10.239.0.2 | Echo request | 1 | 32 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |
| 67 | 10.239.0.2 -> 10.239.0.1 | Echo reply | 1 | 32 | `6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869` (`abcdefghijklmnopqrstuvwabcdefghi`) | IPv4 True; ICMP True |

The companion JSON file contains each authenticated inner packet as hex, including IPv4/ICMP headers and WireGuard padding. These are controlled lab pings, not user application traffic. Keep the plaintext export with the restricted research evidence.
