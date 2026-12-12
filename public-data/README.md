# Curated public result summaries

This directory contains small, derived aggregates prepared for sharing. It intentionally excludes raw and peer-witness evidence, ground-truth manifests, RAM cores, VDI/disk images, packet captures, private or preshared keys, and per-run snapshot identifiers.

## Files

| File | Contents |
| --- | --- |
| `linux-network-metrics.json` | Both the original v1 and amended v2 aggregate network scoring, with TP/FP/FN/TN, precision, recall, false-positive rate, unit counts, and scope notes. Both versions are retained so the scoring change is visible. |
| `linux-disk-metrics.json` | Aggregate post-run disk lifecycle scores and per-scenario counts without individual run IDs or ground-truth rows. |
| `windows-vpn-pilot-summary.json` | Aggregate WireGuard and OpenVPN authenticated-frame and inner-packet counts; no packet bytes, RAM contents, keys, or endpoint addresses. |
| `rosenpass-pilot-summary.json` | Aggregate Rosenpass pilot checks, observed rotation interval, and WireGuard packet counts. The notes explain what cannot be independently recomputed without the withheld secret/truth evidence. |

The JSON files include SHA-256 digests of the local validation records used to prepare each summary. Those source records and underlying evidence are not part of this public bundle. To regenerate these summaries in the original workspace, run:

```powershell
python scripts/build_public_release_data.py
```

That command expects the local `results/` records, which are intentionally excluded from Git. A digest establishes which source record was used; it does not authenticate the collector or prove that the underlying evidence is complete.

These are descriptive results from controlled, small lab studies, not general detection or memory-recovery rates. The Linux network scoring has 30 valid runs; invalid attempts are excluded. Disk lifecycle scoring covers 15 selected post-run snapshots. Windows and Rosenpass figures are single-pilot results. Review each JSON `limits` field before reusing a number.
