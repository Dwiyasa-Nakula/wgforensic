# Formal Linux scoring v2: unanchored VirtualBox PCAP timestamps

**Dated 11 November 2026, after all v1 CLI outputs and v1 scores were saved.** The v1 [scoring specification](formal-linux-scoring-v1.md), its [lock](../results/formal-scoring-v1/evaluator/lock.json), 108 unchanged-tool invocations, and [v1 score](../results/formal-scoring-v1/evaluator/metrics.json) remain preserved. This amendment changes only the network claim time rule and creates a separately named v2 score from the already recorded findings. It does not alter package/configuration scoring, source inputs, ground truth, the tool, or the captures.

## Observed problem

The main captures for all 21 WireGuard-positive runs produced network findings with PCAP timestamps in **1970**, while each host trace record starts and stops in November 2026. A representative `linux-S2-03` initiation was labeled `1970-01-01T00:04:14.531965Z`; the corresponding collector segment is `2026-11-10T04:22:59.8814821Z` to `04:25:52.0298850Z`. The packet's raw `sec` field is small and the tool decodes it as Unix epoch seconds. The precise origin of the VirtualBox trace clock has not been independently established. The CLI's `capture timestamp (UTC)` label is therefore unsupported for these formal captures. The three S4b post-restart segments contain no WireGuard findings. N0, N1, and S0 contain none in their main segments.

Applying v1's absolute UTC boundary rule produces 0 true positives and 120 false negatives across the two network-capable modes, even though the packet structure and flow findings exist. Those results measure an **absolute-time compatibility failure**, not network structure detection. They must remain visible and must not be presented as ordinary network recall.

## Revised network claim window

For v2, a network finding belongs to a run's observation window only when its `source` is the hashed, anonymous PCAP supplied for that exact view and its `locator` identifies a packet in that capture. Check the same packet type, outer source/destination IP and port, response correlation, and non-empty transport rule defined in v1. Do **not** compare its unanchored 1970 timestamp to host UTC. The capture file itself defines the bounded observation window. The S4b post-restart PCAP is a separate view; no packet from the main segment may fill a post-restart unit. This is a mechanical clock-domain correction applied equally to positive and negative units.

No v2 result establishes cross-device packet chronology, a 1-second packet-to-client match, or authenticated handshake completion. The 22/30 host/client/peer clock qualifications still describe those devices' recorded samples; they do not anchor the VirtualBox PCAP clock. Point-event timeline accuracy involving the PCAP is **inconclusive for all 30 runs** until an independent trace-clock anchor is established.

The v2 evaluator uses the saved `case.json` outputs, original opaque-ID mapping, and the same ground-truth scenario/witness records. It writes a new claim-unit CSV and metrics JSON in `results/formal-scoring-v2/`. It must not overwrite the v1 score.
