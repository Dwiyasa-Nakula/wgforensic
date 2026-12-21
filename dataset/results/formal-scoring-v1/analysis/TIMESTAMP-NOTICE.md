# Packet timestamp notice for frozen v1 analyzer outputs

The saved `case.json`, timelines, HTML and PDF reports in this directory are the
unchanged outputs of the frozen 108-invocation analyzer run. Its packet parser
renders the VirtualBox classic-PCAP timestamp field as Unix epoch UTC, placing
network observations in 1970. That interpretation is unsupported for these
formal captures. **Do not cite those packet timestamps as absolute UTC event
times or merge them into a host/guest UTC timeline.**

The 30 main PCAPs and three S4b post-restart segments were independently read
with TShark and a direct PCAP-header audit. All 33 captures have unanchored raw
packet counters. The [audit record](../../formal-independent-pcap-audit/audit.json)
stores capture-specific hashes, raw counter bounds, collector UTC intervals,
and packet-dissection comparisons. The [dated v2 rule](../../../docs/formal-linux-scoring-v2-timestamp-amendment.md)
scores network findings by exact capture membership and packet structure, not
by absolute packet UTC. The original v1 score remains retained as a diagnostic
of the clock-domain mismatch.

This notice is additive. The frozen analyzer outputs and their source hashes
have not been edited.
