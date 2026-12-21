# Formal Linux collection review, 10 November 2026

The [run register](../run-register.csv) contains **30 collected valid runs**, three for each of ten scenarios, and **four preserved invalid attempts**. No planned rows remain. The [matrix audit](formal-matrix-audit-20261110-102409.json) found zero referenced-file integrity mismatches. Its 30 collected run verifications contain **495 passing checks**, and its capture review covers **33 PCAP segments**: one per run plus a second segment for each valid S4b run.

| Scenario | Valid runs | Subsecond timing qualified |
| --- | ---: | ---: |
| N0 | 3 | 3 |
| N1 | 3 | 3 |
| S0 | 3 | 3 |
| S1 | 3 | 2 |
| S2 | 3 | 2 |
| S3 | 3 | 3 |
| S4a | 3 | 0 |
| S4b | 3 | 0 |
| S5a | 3 | 3 |
| S5b | 3 | 3 |
| **Total** | **30** | **22** |

The eight unqualified timing runs are `linux-S1-03`, `linux-S2-04`, all three S4a runs, and `linux-S4b-02` through `linux-S4b-04`. Their collection and integrity status remain valid. Do not use them to assert a subsecond cross-device chronology. The clock qualification is recorded in each `run-manifest.json`.

The four invalid attempts remain outside the 30-run scoring set:

| Invalid ID | Cause | Replacement |
| --- | --- | --- |
| `linux-S0-02` | Ubuntu security mirror returned inconsistent package-index size before installation. | `linux-S0-04` |
| `linux-S2-01` | Peer workload rejected the formal run ID before the intended workload. | `linux-S2-04` |
| `linux-S2-02` | NIC capture finalization failed after the workload. | `linux-S2-05` |
| `linux-S4b-01` | VirtualBox truncated the pre-restart PCAP on VM restart. | `linux-S4b-04` |

The [S0 package amendment](../../docs/formal-linux-amendment-20261110-apt-mirror.md) changed later runs to use the frozen baseline's package indices and the same pinned `wireguard-tools` version. Treat package-index artifacts and incidental repository traffic across that change separately. The [S4b capture amendment](../../docs/formal-linux-amendment-20261110-s4b-capture.md) preserves the first PCAP before restart; the three valid S4b runs passed both PCAP checks.

The matrix audit checked run and verification identities, manifest hashes, captured PCAP bytes and hashes, ground-truth source hashes, paired bundle manifest hashes, snapshot-chain record hashes, and scenario counts. Each per-run finalizer had hashed the full VDI parent chain. This audit checked those stored chain records but did not rehash the underlying VDI bytes. It did **not** calculate claim precision, recall, artifact persistence, or examiner time. Keep `ground-truth-manifest.json` and peer witness files outside analyzer inputs during the next blind scoring stage, following [evidence rules](../../docs/evidence-rules.md).
