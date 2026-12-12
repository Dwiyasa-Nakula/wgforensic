# Formal Linux claim-scoring specification v1

**Frozen 11 November 2026, before running `wgforensic` on the formal input copies.** This specification implements [evidence-rules.md](evidence-rules.md) for the 30 valid rows in [run-register.csv](../results/run-register.csv). Invalid attempts and earlier pilots are excluded. Any change to a claim rule, denominator, or window requires a dated amendment and a new score series; do not silently rescore v1.

## Views and blinding

Create one anonymous **main** view per valid run. N0–S2 use the run's single sanitized client filesystem export and main PCAP. S3–S5b use the *pre-action* export and main PCAP. Create one anonymous **post** view for each S3–S5b run using the post-action export; S4b post views also include the separate post-restart PCAP. Copy only each export's `evidence/` tree and the allowed PCAP into an opaque case folder. Do not copy `export-manifest.json`, run IDs, run notes, live bundles, stimuli, action records, peer records, verification records, ground truth, or snapshot records into analyzer inputs. Keep the opaque-ID mapping under `results/formal-scoring-v1/evaluator/`, separate from the `blind-inputs/` tree. Input-copy hashes must match the source export manifest or capture record before analysis. Blinding applies to the input tree; it does not make an independent human examiner blind if they can access the rest of the workspace.

Freeze the tool version and the SHA-256 of all `wgforensic/wgforensic/*.py` files in a run record before the first formal analysis. Run the unchanged CLI on each main view in three modes: filesystem-only, PCAP-only, and combined. Run filesystem-only on all post views and PCAP-only on the three S4b post views. Preserve the JSON findings and process exit status for every invocation. The evaluator reads the mapping and ground truth only after those findings have been recorded.

## Claim units and windows

Each unit is `(run_id, view, claim, identity, observation_window)`. A unit is positive only if the lab action and independent client/peer witness support it. The 30 main views supply 30 eligible units for each of five claims below. The 15 post views supply an additional 15 units each for installed-package and configuration state. The three S4b post-restart captures supply three secondary network-negative units each for initiation, response, and transport. Report main and post results separately; do not combine stage denominators into an apparent single checkpoint.

| Claim code | Positive output rule | Expected positive main views | Eligible source modes |
| --- | --- | ---: | --- |
| `package_installed` | A current `dpkg status` finding for `wireguard-tools`, `Status: install ok installed`, pinned version `1.0.20210914-1ubuntu4`. Historical install/removal events do not assert current state. | 24/30 (S0–S5a) | Filesystem-only, combined |
| `config_present` | A parsed, non-deleted configuration finding sourced from `/etc/wireguard/wg0.conf`. Key-file names or history mentions alone do not qualify. | 24/30 (S0–S5b except S5a post; all main views are pre-action) | Filesystem-only, combined |
| `handshake_initiation` | A structurally valid initiation finding from the main PCAP, client `192.168.56.10` to peer `192.168.56.20:51820`, inside the capture window. | 21/30 (S1–S5b) | PCAP-only, combined |
| `handshake_response` | A structurally valid response finding in the reverse direction, correlated to an initiation by receiver index, packet order, and capture time. This is a response observation, not authenticated completion. | 21/30 (S1–S5b) | PCAP-only, combined |
| `tunnel_transport` | An encrypted non-empty transport finding on the client/peer flow with a receiver index linked to the opposite-direction handshake sender index. Empty keepalives do not qualify. This does not identify inner application content. | 18/30 (S2–S5b) | PCAP-only, combined |

For main network claims, the observation window is the main PCAP's recorded start through stop, with a **1-second boundary allowance** for capture timestamp rounding or trace start/stop bookkeeping. For S4b post network claims, use only the separate post-restart segment and the same allowance. A packet outside its segment window, on another flow, or with the wrong type does not fill the unit. For current package and configuration state, the window is the named export checkpoint: single for N0–S2, pre for main S3–S5b, and post for S3–S5b post views. File mtimes and package-history dates are not substitutes for checkpoint state.

The clock-qualified 22 runs may be used for later cross-device point-event comparisons with a **1-second absolute UTC tolerance**, after correcting recorded offsets and retaining timestamp resolution. The eight unqualified runs receive no subsecond point-event score; their stage-window classification remains eligible. This v1 score computes claim classification, not point-event timing error. Do not use an unmeasured absolute host/guest time difference as a failure or success.

## Scoring and exclusions

Ground-truth positives are determined from the fixed scenario action together with the saved, independently sourced client/peer state, workload, and capture records. A missing or failed witness makes that unit *inconclusive* and removes it from the denominator. A positive output in a negative unit is a false positive. A missing positive output is a false negative. Multiple findings for the same claim/unit count once; retain raw findings for review. Wrong flow, packet type, or time never becomes a true positive. Record `TP`, `FP`, `FN`, `TN`, and inconclusive counts per claim and source mode. Compute precision `TP/(TP+FP)`, recall `TP/(TP+FN)`, and false-positive rate `FP/(FP+TN)` only when their denominators are nonzero; otherwise report `null`. Do not treat a source mode lacking the claim's required input as an eligible test.

`wgforensic` does not accept the client live-state bundles or peer HTTP/DNS witness as analyzer inputs. Thus active-interface state, authenticated handshake completion, and HTTP/DNS application action are **not scored as CLI claims** in v1. Their separately verified observations remain descriptive; no zero-recall score is manufactured for an unavailable evidence channel. Matching `mac1` to a public key is not authentication.

## Lifecycle analysis

For S3–S5b, compare the same collector's verified pre/post live bundles for `wg0`, and the sanitized pre/post filesystem exports for package and `wg0.conf` state. Report per-run and per-scenario counts with a denominator of 15 matched pairs, keeping each artifact family distinct. The powered-off post-run VirtualBox snapshot and hashed VDI chain form a **separate post-mortem disk view**. A snapshot-chain integrity record does not establish readable deleted-file content or a matched before/after disk-image persistence rate. Report disk artifact extraction or recovery only if the chain is subsequently mounted or extracted read-only and independently verified.

This scoring run is an automated tool evaluation. No manual examiner baseline or examiner-time comparison is implied.
