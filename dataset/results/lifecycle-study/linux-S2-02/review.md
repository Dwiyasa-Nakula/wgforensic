# linux-S2-02: preserved invalid attempt

| Item | Observation | Interpretation |
| --- | --- | --- |
| Formal status | `invalid` in [run register](../../run-register.csv) | Excluded from the 30 valid-run target and all accuracy/persistence denominators. |
| S2 workload | Client/peer records show a successful 1,024-byte HTTP transfer and one DNS query. | The controlled action occurred before the tool failure. It does not make the whole acquisition valid. |
| Outer PCAP | [Preservation record](invalid-preservation.json) gives SHA-256 `dec769db362bb87c75f9d8ca560c4eeb76b99e21a0487debb26fc1c18c55625a`, 3,173,422 bytes. A read-only parser found one initiation, one response, four keepalives, 15 other transport messages, and 21 UDP/51820 packets. | The original `capture.json` still says `tracing`; the later stable hash is a recovery observation, not a timely final capture manifest. |
| Live and file views | Both copied manifests are referenced and hashed in `invalid-preservation.json`. | Useful for diagnosing the attempt, with original acquisition times preserved. |
| Post disk | Powered-off snapshot `linux-S2-02-invalid-post`, UUID `8bcafc14-e85e-4b47-82bb-4dfd4dc7a87e`, has a four-VDI chain in [invalid-disk-chain.json](invalid-disk-chain.json). | Taken after the batch stopped; do not treat the recovery delay as the planned S2 checkpoint interval. |
| Cause and correction | The trace-off command succeeded, then PowerShell rejected assignment to an absent `stop_method` property. The helper now declares that property and uses `Add-Member -Force`. | [Dated amendment](../../../docs/formal-linux-amendment-20261110-s2-capture.md) documents the fix. S2-05 replaces this attempt. |

Seven file hashes named in the preservation record and the invalid register entry matched on independent recheck. The fresh batch preflight and S2-03 remain pending.
