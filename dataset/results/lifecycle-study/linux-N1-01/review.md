# Formal N1-01 review

Reviewed 9 November 2026. This is the unrelated-UDP negative control, the second of 30 planned Linux rows.

| Evidence | Result |
| --- | --- |
| Baseline and register | Restored v3 `d136ee20-41b8-4c48-98f7-f6700fb2500a`; `run-register.csv` marks `linux-N1-01` collected. The 16/16 preflight was `preflight-20261109-155556.json`. |
| Stimulus and PCAP | A 22-byte UDP payload went from `192.168.56.10:55695` to `192.168.56.1:51820`. The independent TShark field extraction returned exactly one UDP/51820 packet with payload `not-a-wireguard-packet`, and zero decoded WireGuard frames. SHA-256 of those 22 bytes is `d46ae12dab22b0537fa9d4d6baaf506efdb2caf860b8eb3cd461e92b34e38311`, matching `stimulus.json` and the verifier. The PCAP SHA-256 is `6380eef8969597b121359bae00234dbf089b283590bf6902238cd500778bb01f`. |
| Client state | Verification passed 9/9 checks. All 26 live file hashes and six sanitized-export file hashes matched; `wireguard-tools`, `wg0`, and exported WireGuard configuration were absent. The journal export listed zero WireGuard-specific records. |
| Post-run disk | Powered-off snapshot `linux-N1-01-post` has UUID `fd745cfc-f366-43a6-957b-efb1867e9a6e`. The four-VDI chain descends from the frozen v3 chain; the new tip VDI SHA-256 is `6d18deaf489d48961b729c58b37c5cae30934cb6c66ba16ec2b1b0e9b99b366d`. |
| Timing | Client offset changed from +111.385 ms to +109.045 ms, a 2.340 ms shift. Best half-round-trip bounds were 3.459 and 1.955 ms; Windows Time was synchronized at both samples. Fine timing is qualified for this run. |

The destination port alone would be a false WireGuard indicator. The packet content and absence of a WireGuard interface support this controlled negative label. This later review leaves the hashed acquisition sources unchanged. It does not measure persistence or analyzer accuracy.
