# WireGuard keys recovered from the October VM core

**12 November 2026 supplement:** A later, separate read-only [session-key test](decryption-attempt.json) found two first-session receiving-key fields in this same verified core. ChaCha20-Poly1305 authentication succeeded for **15** packets in the matching October PCAP. The [inner-packet validation](decrypted-validation.json) found 13 IPv4 packets with valid header checksums, including the exact 1,024-byte lab workload in packet 13 and a `pilot.test` DNS A answer of `10.239.0.2` in packet 19. No key bytes or plaintext packets were exported. The static-identity scan described below remains a distinct earlier method; static private keys alone did not yield this decryption. See the [complete artifact report](../../report/complete-artifact-findings-20261112.md) for source paths and scope.

**Result, 4 November 2026:** A targeted read-only scan of the preserved VirtualBox ELF core found the effective static private keys for **both** WireGuard peers in the 30 October namespace pilot. Each 32-byte candidate was immediately adjacent to its expected raw public key inside a file-backed `PT_LOAD` guest-memory segment, had the kernel's clamped scalar form, and independently derived that same public key through X25519. The [redacted scan record](scan.json) stores all offsets, guest physical addresses, counts and verification flags without exporting key bytes.

## Source and method

| Input | Observation |
| --- | --- |
| [VM core](../../vm-data/vmcore-20261030-223841/ubuntu-vmcore.elf) and [acquisition manifest](../../vm-data/vmcore-20261030-223841/manifest.json) | 4,317,911,596-byte VirtualBox ELF core, acquired `2026-10-30T15:38:42.0248237Z`–`15:38:56.5532356Z`; full read-only SHA-256 scan matched manifest `3d551e77a73d2e6473c900160d7e8ce2a40d999c8b5d3ea3cf2c7687487af362`. |
| [Guest pilot ground truth](../../vm-data/wg-netlab-20261030-223825/ground-truth.json) and [namespace live collection](../../vm-data/wg-live-20261030-223905/) | Expected client/server public keys agreed between the saved pilot record and both namespace `wg-public-key.txt` snapshots. These are lab-generated identifiers, not independent examiner labels. |
| [Analysis script](../../scripts/analyze-vbox-wg-memory.py) | Parsed ELF64 program headers, searched known 32-byte public keys in the full core while hashing it, then checked the next 32 bytes only within the same `PT_LOAD` segment. It did not write to the source core. |

Oracle documents `VBoxManage debugvm dumpvmcore` as a VM core with `PT_LOAD` guest physical-memory ranges. The Linux WireGuard `noise_static_identity` structure places `static_public[32]` immediately before `static_private[32]`; its setter clamps the stored private scalar. Those source details define this targeted test. [VirtualBox VM core format](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/Troubleshooting.html), [WireGuard `noise.h`](https://git.zx2c4.com/wireguard-linux/tree/drivers/net/wireguard/noise.h?id=da10a4b626657387845f32d37141fc7d48ebbdb3), [WireGuard `noise.c`](https://git.zx2c4.com/wireguard-linux/tree/drivers/net/wireguard/noise.c).

## Verified observations

| Role | Raw public-key occurrences | Valid adjacent private-key copies | Private-key file offsets | Guest physical addresses |
| --- | ---: | ---: | --- | --- |
| Client | 5 | 1 | `834009188` | `0x31b91e38` |
| Server | 6 | 2, with one unique scalar | `1230420068`, `1597361412` | `0x4959de38`, `0x5f38f2d8` |

Every listed copy passed clamping and public-key derivation checks. Other occurrences of the public bytes were not classified as private-key structures. This is a result for **one instrumented lab core**, not a general recovery-rate measurement. The core capture ended about two seconds before the second WireGuard handshake, so it does not establish that the same session keys were present across the later live checkpoint.

The private scalars are stored locally in a [restricted key file](../../vm-data/recovered-secrets-20261030-223841/wireguard-static-private-keys.json). The file is **not part of the shareable report**. Its SHA-256 is `a013f23762c6abf09970665ff665a5bc3c59c97fe093203e5d270aa73f313188`; the ACL grants the project owner `<HOST>/<USER>`, the analysis sandbox identity, SYSTEM and local Administrators. No private-key values were printed in the scan record, this finding, the PDFs or the chat.

## Interpretation limits

- The recovered bytes are the **effective clamped kernel static private scalars**. They may differ in clamp bits from an original user-supplied `PrivateKey` string, while deriving the same public keys.
- They are **not** ephemeral WireGuard handshake keys, transport session keys, Rosenpass PSKs or decrypted traffic. WireGuard's forward secrecy means a static private key alone does not disclose past data-packet plaintext. [WireGuard known limitations](https://www.wireguard.com/known-limitations/).
- The October core predates the Rosenpass pilot and cannot answer whether that later pilot's PSK was in memory. No Rosenpass-specific core was captured.
- A failure to find an adjacent static key in some other core would not prove that key material was absent; this method relies on the known public key and the inspected kernel structure.

To repeat the redacted analysis from the project root, use:

```powershell
python scripts/analyze-vbox-wg-memory.py `
  --core 'vm-data/vmcore-20261030-223841/ubuntu-vmcore.elf' `
  --manifest 'vm-data/vmcore-20261030-223841/manifest.json' `
  --ground-truth 'vm-data/wg-netlab-20261030-223825/ground-truth.json' `
  --live-root 'vm-data/wg-live-20261030-223905' `
  --output 'results/memory-analysis-20261030-223841/scan-recheck.json'
```

The default output is redacted. A new restricted secret export requires `--secret-dir` pointing to a **nonexistent** folder and, on Windows, `--grant-principal` naming the project owner. Do not rerun the export merely to inspect the already recovered file.
