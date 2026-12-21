# Windows WireGuard protected profile pilot

WireGuard Manager imported the known lab tunnel profile through its watched directory on 26 November 2026. It removed the staged `.conf` after creating the 478-byte protected profile at `C:\Program Files\WireGuard\Data\Configurations\wg-winpilot-dpapi-01.conf.dpapi`. The original lab tunnel service was running during import. The input SHA-256 matches the service profile recovered from the earlier powered-off pilot snapshot. [WireGuard Windows enterprise usage](https://git.zx2c4.com/wireguard-windows/about/docs/enterprise.md) and [offline pilot](../windows-wireguard-pilot-01/run-notes.md)

| Evidence view | File | Contents and finding |
| --- | --- | --- |
| Live import | [`import-state.json`](import-state.json) | UTC import timestamps, manager status, source profile hash, guest protected profile path and size, staged plaintext removal, and original tunnel status. |
| Live acquisition | [`encrypted-acquisition.json`](encrypted-acquisition.json) | The guest administrator's direct read was denied. `Robocopy /B` copied the ciphertext to a guest staging directory. The JSON records the guest copy's byte count and SHA-256. |
| Live acquisition | [`wg-winpilot-dpapi-01.conf.dpapi`](wg-winpilot-dpapi-01.conf.dpapi) | The 478-byte encrypted WireGuard tunnel configuration. Executing `Get-FileHash` on the received copy produced the same SHA-256 as the guest staging copy, `6523a8bc6f1f1dc9ee3b8bb1c5960fc0011cba3a7eb90af2a8bab24bd66f3214`. |
| Live validation | [`protected-profile-validation.json`](protected-profile-validation.json) | The native WireGuard tunnel service loaded the protected file. Its public identity matched the expected lab identity, the handshake timestamp was nonzero, and the client received two tunnel ICMP replies. The temporary tunnel service was removed and the original service was restored. |

The activation confirms native use of the encrypted configuration on the same Windows VM. The retained artifact is ciphertext. The evidence comes from live acquisition and activation. The earlier post-mortem snapshot covered the original plain service profile. [Memory and packet decryption follow-up](../windows-wireguard-memory-20261126-011914/run-notes.md)
