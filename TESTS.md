# Test and experiment inventory

This file describes the test code and published aggregate datasets included in this repository. It is not a fresh test execution log. Individual captures, ground-truth records, run registers, and validation JSON remain in the private research workspace and are not committed.

## Reproduce synthetic tests

From `wgforensic/`:

```powershell
python -m unittest discover -s tests -v
```

These tests build their own small fixtures or local traffic. They check parser and report behavior, redaction, Windows manifest validation, memory-scan boundaries, Rosenpass acceptance conditions, and controlled workload helpers. They do not authenticate acquisition provenance, validate every image format, or recalculate the held-out research metrics. See [the code inventory](wgforensic/TOOL-INVENTORY.md) for each test file and scope.

## Research datasets summarized here

| Study | Published file | Scope |
| --- | --- | --- |
| Linux WireGuard network analysis | [`public-data/linux-network-metrics.json`](public-data/linux-network-metrics.json) | 30 valid runs. Original and amended claim scoring are both retained; invalid attempts are excluded. |
| Linux disk lifecycle analysis | [`public-data/linux-disk-metrics.json`](public-data/linux-disk-metrics.json) | 15 post-run snapshots across lifecycle scenarios. |
| Windows WireGuard and OpenVPN memory pilots | [`public-data/windows-vpn-pilot-summary.json`](public-data/windows-vpn-pilot-summary.json) | One controlled pilot per product; packet and memory search totals, not a recovery-rate estimate. |
| Rosenpass-assisted WireGuard pilot | [`public-data/rosenpass-pilot-summary.json`](public-data/rosenpass-pilot-summary.json) | One development pilot with endpoint-instrumented PSK checks and an observed later epoch. |

The public summaries are derived from local validation records. Their source-record digests aid provenance tracking but do not authenticate the collectors, prove evidence completeness, or let readers independently recompute withheld results. Read each JSON `limits` field and [the public-data notes](public-data/README.md) before quoting results.

The procedures are documented in [the controlled Linux walkthrough](docs/controlled-linux-study-walkthrough.md), [evidence rules](docs/evidence-rules.md), [formal protocol](docs/formal-linux-protocol-v1.md), [live and memory acquisition guide](docs/live-and-memory-acquisition.md), and [Windows VPN protocol](docs/windows-multi-vpn-protocol.md). Those procedures describe a controlled lab; they are not claims that every acquisition script is portable or that every product has been repeatedly evaluated.
