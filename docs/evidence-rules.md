# Evidence and scoring rules

These rules are the interpretation and evaluation contract for [plan.md](../plan.md). They must be frozen before held-out cases are analyzed. They describe what an observation can support; they do not imply that any planned artifact has been found in a real experiment. Protocol limits are based on the [WireGuard specification](https://www.wireguard.com/protocol/) and its [known limitations](https://www.wireguard.com/known-limitations/).

## Claim levels

| Claim | Minimum supporting observation | What remains unproven |
| --- | --- | --- |
| Software presence | Versioned package record, verified binary, or installation event. | Configuration or use. |
| Configuration | Readable WireGuard/NetworkManager configuration, or a recoverable deleted entry with content. A filename-only hit is a weaker candidate. | Activation, peer contact, or traffic. |
| Activation | Service/interface start event or a live interface state record. An enablement symlink supports boot configuration, not actual start. | Successful handshake. |
| Handshake attempt | Valid initiation layout in a capture or explicit initiation log. | Recipient received or accepted it. |
| Response observed | Valid response layout correlated to an initiation by receiver index, direction, and time; annotate any matching candidate-key `mac1`. | Authenticated completion from passive bytes alone. |
| Corroborated handshake completion | Endpoint runtime state or explicit endpoint log consistent with the captured exchange, plus no contradictory trace. State which side observed it. | Application activity. |
| Tunnel traffic | Transport packets whose receiver index corresponds to a sender index observed in the opposite-direction handshake, or reliable endpoint counters. | Decrypted payload type or user action. A 32-byte transport message is an encrypted empty keepalive. |
| Application activity | Lab server/application log or properly decrypted inner traffic tied to the run and tunnel. | Human identity unless independently evidenced. |

WireGuard `mac1` is computed using the receiver's **public** key and can be forged. A matching value means only that packet bytes are consistent with that candidate receiver key. A response and subsequent transport can strengthen a timeline interpretation, but a passive capture by itself does not authenticate either peer. An endpoint IP may change with NAT or roaming, and a public key is not a person's identity.

The tool's `level` currently uses broad categories from its original model (`presence`, `configuration`, `activation`, `handshake`, `activity`, `context`). Read the event name, title, and data alongside that category. `wg_initiation` and `wg_response` are observations within `handshake`, not claims of completion. `wg_transport` means encrypted tunnel traffic was observed, not an application action. A matching `mac1` is stored as `candidate_receiver_public_key` with a limitation note.

## Confidence and uncertainty

`confirmed` means the stated **narrow** observation was directly verified by a source, such as the exact bytes of a configuration or endpoint log statement. `probable` means a strong but incomplete inference, such as a structured packet observation or a single explicit service record. `possible` means a heuristic, metadata-derived, or incompletely corroborated candidate. Confidence never upgrades a claim to a different level.

Every finding must carry source path or capture, method, hash where bytes were read, and locator (line, journal offset, or packet number). File modification, creation, and access times must retain their distinct meanings. Record timezone, clock offset, and timestamp resolution; when timezone is unknown, report the timestamp as local with unknown zone and keep it separate from a UTC-sorted timeline. A missing artifact is **inconclusive** unless acquisition and retention conditions establish that it should have been available.

Treat command history as evidence a command was entered, not that it succeeded. Treat service enablement as configured persistence, not as proof that boot activation occurred. Treat journal persistence as conditional on the system's journal storage configuration and acquisition method. Treat deleted directory entries as candidates until file content is recovered and checked.

## Ground-truth record

Keep the evaluator's event log outside tool inputs. Use one row per event with the following fields:

| Field | Definition |
| --- | --- |
| `run_id`, `scenario_id`, `replicate` | Stable run identity, S0–S5b or N0/N1 condition, repetition number. |
| `event_id`, `event_type`, `event_time_utc` | Unique event, predefined type, recorded UTC time with precision. |
| `actor`, `peer_public_key`, `endpoint` | Client/server/application role and identifiers actually known. Do not infer a human identity. |
| `stimulus`, `expected_evidence` | Exact action and the predicted *candidate* records; predictions are not results. |
| `acquisition_time_utc`, `clock_offset_ms` | Acquisition point and measured offset for the source clock. |
| `verified_available`, `verification_source`, `verification_locator` | Whether a particular artifact instance was independently readable at acquisition, with provenance. |
| `notes` | Logging mode, collector interference, missing data, or unexpected events. |

For claim scoring, predefine the unit as `(run_id, claim_level, event_type, peer or interface, observation window)`. A true positive requires the correct type, identity, and time window; a false positive is a reported claim in a ground-truth-negative unit; a false negative is a missed positive unit. Fix the candidate windows and tolerance before evaluation. Report inconclusive units separately, then calculate precision, recall, and false-positive rate from the remaining counts. Artifact recovery uses independently verified readable instances as its denominator; persistence uses matched before/after instances and is a different measure.

## Redaction

Export private keys and preshared keys only as redacted fingerprints. Omit configuration hook commands from default reports because arbitrary commands may contain unrelated secrets. Do not copy raw configuration, shell history, or logs into a shared report. The lab's synthetic keys can be distributed only when intentionally generated for a public fixture and clearly labeled as non-production.

