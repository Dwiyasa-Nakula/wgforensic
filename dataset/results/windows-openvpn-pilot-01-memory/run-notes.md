# Windows OpenVPN memory follow-up

This follow-up uses the saved `windows-openvpn-pilot-01-post` snapshot and the existing controlled U24 listener at `192.168.56.105:1194/UDP`. The snapshot’s two VDI hashes match those used for the post-mortem inventory. [Snapshot verification](../windows-openvpn-pilot-01/post-run-snapshot-verification.json)

U24 started an outer UDP capture on `enp0s8` and an inner ICMP capture on its `ovpnwinpilot` tunnel interface. The first capture window expired before the restored VM powered on and its files contain only capture headers. [First capture start](capture-start-utc.txt)

After the named snapshot booted, U24 observed AES-256-GCM on the connection from Windows UDP port `55240`. Capture 02 started at `05:15:54.579Z`. The Windows guest stopped responding before the activation script could restart the connection or start the outbound Windows probes. U24 sent peer-to-Windows probes starting at `05:17:24.613Z`. The peer session timed out at `05:17:46.175Z`.

The received capture copies matched the SHA-256 hashes computed on U24. The outer view contains 31 OpenVPN data packets. The inner view contains 234 ICMP records. Twenty-three peer-to-Windows pairs share the expected lengths and fall within 250 ms on the U24 clock. These are candidate pairs for tag verification. A RAM image from the stalled VM can be checked for retained session state, with the time gap stated explicitly. [Outer capture](capture02/outer.pcap), [inner capture](capture02/inner.pcap), [transfer hashes](capture02/peer-capture.sha256), and [candidate frame locations](capture02/capture-pair-summary.json)

The offline validator checks intact AES-256 encryption schedules against the paired captures. It requires an authenticated AES-GCM tag and an exact match to a captured inner packet before accepting a key candidate. It passed a synthetic schedule and tag test, including rejection of modified ciphertext. The validator records frame locations and counts. [Project validator](../../scripts/verify_openvpn_memory_transport.py), [OpenVPN AEAD format](https://github.com/OpenVPN/openvpn3/blob/master/openvpn/crypto/crypto_aead.hpp), and [AES standard](https://csrc.nist.gov/pubs/fips/197/final)

## RAM acquisition and authenticated decryption

VirtualBox recorded the Windows VM as running during the host acquisition from `2026-11-27 05:29:42.486 UTC` to `05:30:09.299 UTC`. The 6,606,241,900-byte ELF core matches the acquisition SHA-256 `cb64a08b5906254f4c21ebf32da97af333ac5b1fc473417aa0007b2b637cfeb0`. The acquisition started about **11 minutes 57 seconds** after the last saved outer packet on the nominal clocks. The guest had stalled and U24 had timed out the session. This supports retention in the sampled RAM after that event. The clocks were not qualified for precise cross-machine elapsed-time claims. [Core manifest](../../vm-data/windows-openvpn-pilot-01-memory/manifest.json)

The scan tested 338 distinct keys from 364 verified AES-256 schedule instances in the file-backed guest RAM. A recovered key authenticated **31 of 31 U24-to-Windows data frames** on client UDP port `55240`, for OpenVPN key ID `0`. PyCryptodome and OpenSSL independently verified every AES-GCM tag and agreed on the plaintext. The reverse direction has no outer data frames in this capture. [Initial validation](capture02/transport-validation.json), [per-frame results](capture02/transport-content-validation.json), and [OpenSSL EVP verification](https://docs.openssl.org/master/man3/EVP_EncryptInit/)

| Evidence file | What it contains |
| --- | --- |
| [`windows-vmcore.elf`](../../vm-data/windows-openvpn-pilot-01-memory/windows-vmcore.elf) | The 6.15 GiB VirtualBox guest RAM core. The scanner examined 18 file-backed sets of guest physical pages. |
| [`memory-observations.json`](memory-observations.json) | Byte offsets and guest physical addresses for exact ASCII or UTF-16LE matches. Examples include the connector filename, `.ovpn` filename, lab server certificate name, peer endpoint, tunnel IPv4 address, and the lab probe marker. These strings identify bytes in the core without attributing them to an individual process. |
| [`outer.pcap`](capture02/outer.pcap) | 31 encrypted OpenVPN transport frames seen on the peer's host-only interface. Frames `1–5` and `8–10` decrypted to the documented 16-byte OpenVPN keepalive. [OpenVPN keepalive implementation](https://build.openvpn.net/doxygen/ping_8c_source.html#l00041) |
| [`inner.pcap`](capture02/inner.pcap) | 234 ICMP records captured on the peer tunnel interface. The first 23 requests match authenticated outer frames byte for byte. They have valid IPv4 and ICMP checksums and run from `10.240.0.1` to `10.240.0.2`. Two use 56-byte payloads. The other 21 use 80-byte payloads containing `OVPN-RAM-PEER-02`. |
| [`transport-content-validation.json`](capture02/transport-content-validation.json) | The authenticated outer frame numbers, paired inner frame numbers, ICMP identifiers and sequence numbers, lengths, and checksum results. For example, outer frame `31` matches inner frame `23`. The record omits key bytes and plaintext payload bytes. |

The other 211 inner records have no matching authenticated outer frame in this corpus. The validated packets came from the recorded lab session and establish decryption of its saved peer-to-Windows data.
