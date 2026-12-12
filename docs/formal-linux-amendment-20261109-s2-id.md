# Formal protocol amendment: S2 peer witness ID guard

**Dated 9 November 2026, after the failed `linux-S2-01` start and before any replacement attempt.** This amendment supplements [procedure v1](formal-linux-protocol-v1.md); it does not change the declared workload, observation time, baseline, or evidence checks.

The client restored v3, installed the pinned package, activated both WireGuard interfaces, and recorded a handshake. At the peer HTTP/DNS witness start, `Control-LinuxStudyPeerWorkload.sh` printed `Invalid S2 run ID.` and exited before starting the application server. NIC tracing stopped and the wrapper marked `linux-S2-01` **invalid**. No client HTTP/DNS workload or S2 completion occurred. The partial [run notes](../results/lifecycle-study/linux-S2-01/run-notes.md) and capture remain preserved. The running client is to be acquired as an invalid attempt before its normal shutdown and separately labeled post snapshot.

The cause was two rehearsal-only ID guards. The original preflight recorded these script SHA-256 values:

| Peer script | Pre-failure hash | Corrected hash |
| --- | --- | --- |
| `Control-LinuxStudyPeerWorkload.sh` | `3f0af99268df413b5505fd95e9b745a0d8c333dff2cab2a87a5eed1217e588a0` | `a2c148febc51d82a02541ac5e0e9d2160fe3031f2328a47b9bda04e6b27e16b0` |
| `peer_linux_study_workload.py` | `c27d637b567b434269eae294aa3d3b7028d7545b9b73132b4621c7483b53d24a` | `f4f16265d598a28c48b71137fb92ca0883ebb4304ba4672a48e482c0e1e9e46c` |

The corrected guards accept the original `rehearsal-S2-NN` form and formal `linux-S2/S3/S4a/S4b/S5a/S5b-NN` forms. They still reject unrelated IDs. [The regression test](../tests/test_formal_peer_workload_ids.py) drove both actual validation paths: it failed on the formal ID before the change and now passes. Bash syntax and Python compilation also pass. These local checks do not replace a full S2 VM run.

The original `linux-S2-01` remains invalid and must not be silently reused or scored. After its partial evidence is preserved, a **new 16/16 preflight** must capture the corrected script hashes before `linux-S2-02` is started. To obtain three valid S2 repetitions, the study will need an explicitly registered `linux-S2-04` replacement attempt after S2-02 and S2-03. The invalid attempt remains visible, so the eventual register will contain 31 attempts for 30 target valid runs. No S2 accuracy or persistence result is claimed from the invalid row.

The [invalid-attempt preservation record](../results/lifecycle-study/linux-S2-01/invalid-preservation.json) was completed later on 9 November. It hashes the original partial PCAP, copied live/export manifests, and a powered-off `linux-S2-01-invalid-post` four-VDI chain. The [review](../results/lifecycle-study/linux-S2-01/review.md) keeps this later acquisition separate from the stopped packet capture.
