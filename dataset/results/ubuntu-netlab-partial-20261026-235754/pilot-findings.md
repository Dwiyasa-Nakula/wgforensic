# Isolated Ubuntu network pilot: partial run

**Run:** `wg-netlab-20261026-235754`  
**Collection:** 26 October 2026, 16:58 UTC  
**Source:** [Ground truth](../../vm-data/wg-netlab-20261026-235754/ground-truth.json), [PCAP](../../vm-data/wg-netlab-20261026-235754/traffic.pcap), and [analyzer case](case.json).  
**Status:** **Failed after HTTP**, before the DNS stimulus. Keep this run as a partial pilot, not as a completed S1/S2 experiment.

The script created two temporary Linux network namespaces with a synthetic WireGuard client and peer. The ground-truth record shows both endpoint handshake timestamps became nonzero at 16:58:14 UTC. It then records a successful HTTP transfer of a 1,024-byte synthetic file at 16:58:15 UTC. The copied file's SHA-256 matches the hash in the ground-truth event. A Python event-field naming error stopped the script before DNS; the error has been corrected for the next run. The script attempted namespace cleanup in its finalization path; this bundle has no separate post-run namespace inventory.

The copied PCAP is 5,518 bytes, and its SHA-256 matches the hash stored in the [case report](case.json). The analyzer produced **eight findings**, **two configured public keys**, and **one packet-level initiation/response correlation** with no report warnings. It saw two initiation packets, one response, one keepalive aggregate, and two directional transport aggregates containing six packets each. The candidate receiver key matched the `mac1` field in both initiations and the response. These packet observations do not independently authenticate either peer; the endpoint runtime timestamps in the separate ground-truth record support the narrower conclusion that this controlled lab tunnel completed a handshake.

The recorded HTTP response and file hash support the synthetic application transfer in this run. The encrypted outer PCAP alone does not reveal the HTTP content. DNS was not executed, and no statement about DNS traffic is made from this capture.

This run tests the packet parser on a real WireGuard capture and checks its correlation against independently recorded endpoint state. It does not test disk-image recovery, deletion/reboot persistence, Windows artifacts, or research metrics. The [full protocol](../../docs/lab-protocol.md) still requires repeated controlled runs with frozen conditions, snapshots, and a manual analysis baseline.
