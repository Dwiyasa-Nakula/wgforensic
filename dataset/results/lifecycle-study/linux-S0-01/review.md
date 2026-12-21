# Formal S0-01 review

Reviewed 9 November 2026. This is the installed and configured but inactive WireGuard condition, the third collected row in the controlled Linux study.

| Evidence | Result |
| --- | --- |
| Baseline and package | V3 `d136ee20-41b8-4c48-98f7-f6700fb2500a` was restored. `client-setup.json` and the copied dpkg status both record `wireguard-tools` version `1.0.20210914-1ubuntu4` as installed. |
| Configuration | `/etc/wireguard/wg0.conf` was exported in sanitized form with client address `10.239.0.1/32`, peer endpoint `192.168.56.20:51820`, and public keys. Its `PrivateKey` line was removed from the export. The setup record reports mode `0600` for the original configuration and no active `wg0` interface. The original post-run VDI may still contain the synthetic private key, so preserve it as restricted lab evidence. |
| Live and network | Verification passed 11/11 checks, including 26 live and seven export file hashes. The live bundle has no `wg0` link. The PCAP SHA-256 is `4a34584417118ca0414975aafa469d4135a2576b675e7d0714b4fc3945d2c138`; independent TShark inspection found zero UDP/51820 and zero decoded WireGuard frames in this interval. |
| Post-run disk | Powered-off snapshot `linux-S0-01-post` is `71d628e2-d252-490d-89e9-b7a65d67031a`. The four-VDI chain has the frozen v3 ancestors and a new tip with SHA-256 `7707710baa25518f0e62e62677e48b1f05d2d3f39c25376995bfa10d8ee28a90`. |
| Timing | Client offset changed from +107.573 ms to +88.243 ms, a 19.330 ms shift. Best half-round-trip bounds were 3.011 and 1.876 ms. Windows Time was synchronized at both measurements, so fine timing qualified. |

S0 demonstrates that installed utilities and configuration are evidence of preparation, while the captured interval and live interface check do not establish tunnel use. This review leaves hashed acquisition files unchanged. No persistence or accuracy rate follows from this one run.
