# Formal S1-01 review

Reviewed 9 November 2026. This is the handshake-only condition, the fourth collected Linux row.

| Evidence | Result |
| --- | --- |
| Baseline and setup | V3 `d136ee20-41b8-4c48-98f7-f6700fb2500a` was restored and `wireguard-tools=1.0.20210914-1ubuntu4` installed. The client and peer setup records agree on the public identities and outer addresses. |
| Handshake and live state | Verification passed 12/12 checks. Both client and peer record the same latest handshake epoch `1794242368`; the peer records client outer endpoint `192.168.56.10:44213`, and the client records peer endpoint `192.168.56.20:51820`. The client live bundle has an active `wg0` link and its public key matches the setup record. |
| Independent packet check | TShark decoded six UDP/51820 packets: one initiation from `192.168.56.10:44213`, one response from `192.168.56.20:51820`, and four client keepalives. The PCAP SHA-256 `d97596a36b524f6c589ce1a608572d6c1f4ad5db28aae052f8f026d53ce8d9dd` matches the capture record. No client HTTP/DNS workload record was produced for S1. |
| Client export | All 26 live and seven sanitized-export file hashes matched. The exported `wg0.conf` has its private key redacted. The copied journal export lists three WireGuard-related entries. |
| Post-run disk | Powered-off snapshot `linux-S1-01-post` is `747a3edd-81bd-4dbe-ac41-95dbbb7d8c4c`. Its four-VDI chain descends from the frozen v3 chain; the new tip SHA-256 is `110161c5d9cefa6bdfed889600b9fa56865ae67ddd7dcca6746d2033602ef07b`. |
| Timing | Client offset shift was 45.487 ms and peer shift 21.860 ms. All best half-round-trip bounds were below 7 ms and Windows Time was synchronized at both ends. Fine timing qualified. |

The observed handshake and keepalives establish tunnel activity during this capture. They do not establish application traffic or plaintext contents. This later review leaves hashed acquisition sources unchanged.
