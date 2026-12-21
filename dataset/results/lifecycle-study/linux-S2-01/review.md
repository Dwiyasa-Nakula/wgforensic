# Invalid formal S2-01 attempt

Reviewed 9 November 2026. **Status: invalid, not a completed S2 replicate.** The client reached the S1 handshake stage. The peer workload control script then rejected the `linux-S2-01` ID before starting its HTTP/DNS server, so the client workload did not run.

| Preserved source | What it establishes |
| --- | --- |
| `capture.json` and `outer.pcap` | The partial capture SHA-256 is `3126b33eb3e4db72b6b59e3a9ac121a04d44e8d4fd0c0e17915f693e5976abf1`. Independent TShark inspection decoded one initiation, one response, and one keepalive on UDP/51820. These packets show the preliminary tunnel handshake, not the planned application workload. |
| `client-setup.json`, `client-handshake.json`, `peer-activation.json` | They record the pinned package, new client public identity, peer activation, and client handshake before the failure. They are partial action records, not an S2 ground-truth bundle. |
| `vm-data/wg-live-linux-S2-01-invalid/` and `vm-data/wg-pilot-linux-S2-01-invalid/` | These were copied **after** the failed workload start and **after** NIC tracing stopped. Their manifests are hashed in `invalid-preservation.json`; the live bundle shows `wg0` still active. They must not be treated as synchronized with the stopped PCAP. |
| `clock-after-failure.json` | A post-failure client clock measurement. It does not qualify S2 application timing because no application workload occurred. |
| `invalid-disk-chain.json` | Powered-off `linux-S2-01-invalid-post` snapshot UUID `80b5c4ee-d233-4007-876e-5b7a5e77a105`. Its four-VDI chain descends from the frozen v3 chain; the invalid-run tip SHA-256 is `7c14822a63ea1f9fd66bb618b7d8f0a1782adfc4c01912a06b0857995d07b59d`. |

The preserved PCAP, live manifest, export manifest, and disk-chain file all match the hashes in `invalid-preservation.json`. The [dated amendment](../../../docs/formal-linux-amendment-20261109-s2-id.md) records the guard bug, fixed script hashes, and replacement rule. This row remains visible as `invalid` in the register; it is excluded from completed-run and accuracy denominators.

The original snapshot chain can contain the synthetic client private key. Keep its VDI files restricted to the lab; the copied configuration export has the private key redacted.
