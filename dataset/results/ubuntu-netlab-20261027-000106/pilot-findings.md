# Isolated Ubuntu WireGuard network pilot

**Run:** `wg-netlab-20261027-000106`  
**Status:** Completed S1/S2 development pilot. This was one synthetic network-namespace run, not a VM disk-image or persistence experiment.  
**Sources:** [endpoint and application ground truth](../../vm-data/preserved/wg-netlab-20261027-000106/ground-truth.json), [outer packet capture](../../vm-data/preserved/wg-netlab-20261027-000106/traffic.pcap), [DNS server log](../../vm-data/preserved/wg-netlab-20261027-000106/dns-events.jsonl), and [analyzer case](case.json).

The script built a client and peer in temporary Ubuntu network namespaces. Its public-key configuration is a **generated analysis input**, not a configuration recovered from the VM disk. The ground-truth record reports that both endpoints had a nonzero latest-handshake timestamp at **2026-10-26 17:01:20 UTC**. A 1,024-byte HTTP file transfer completed at **17:01:21 UTC**; the exported file hash matches the hash recorded by the client. A separate DNS server log recorded the `pilot.test` query, and the client received `10.239.0.2` as the answer at **17:01:21 UTC**.

The regenerated report now displays observed **outer source and destination IPs** in each packet finding. In this synthetic namespace capture they are `172.31.254.1` and `172.31.254.2`; the inner tunnel addresses are `10.239.0.1` and `10.239.0.2`. These namespace addresses are not the Ubuntu VM's bridged LAN address (`192.168.1.22`) and do not identify a public source address beyond NAT.

| PCAP / tool observation | Count | Interpretation |
| --- | ---: | --- |
| Handshake initiation packets | 2 | Both `mac1` fields match the candidate responder public key. The second initiation preceded the observed response; this run's script brought up the client before the responder, which may explain a startup retry. That ordering has been corrected for future runs. |
| Handshake response packet | 1 | Its `mac1` matches the candidate initiator public key; packet indices and direction link it to the second initiation. |
| Keepalive aggregate | 1 packet | Encrypted empty WireGuard transport; no application action inferred. |
| Encrypted transport aggregates | 13 packets: 7 client→server, 6 server→client | Supports tunnel traffic. The outer capture alone does not identify HTTP, DNS, or transferred file content. |

`wgforensic` generated **8 findings, 9 timeline entries, 2 public-key identities, 1 initiation/response correlation, and 0 warnings**. The observed `mac1` values demonstrate consistency with configured candidate receiver keys. They do not authenticate the sender by themselves. The endpoint `wg show` timestamps separately support completed lab handshake; the client/server application records support the HTTP and DNS actions.

The capture's SHA-256 matches the value in both ground truth and the case's evidence manifest. The preserved copy's file hashes match the first copy. Using `scp -p` corrected a provenance issue: the first copy gave the generated configuration a transfer-time modification timestamp after the packet events; the preserved copy records its VM source time as **17:01:14 UTC**, before interface activation. The case was rebuilt from that preserved copy, and its evidence note states the configuration's synthetic origin.

This run validates the prototype against one real WireGuard capture and independently recorded endpoint/application events. It does **not** measure artifact recovery, post-disconnect/reboot persistence, false-positive rate, Windows differences, or population-level accuracy. A TShark cross-check, VM/kernel version inventory, repeat runs, snapshot-based acquisitions, and a manual examiner baseline are still required by the [research plan](../../plan.md).
