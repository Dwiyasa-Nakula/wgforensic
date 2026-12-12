# Rosenpass + WireGuard development pilot

This S7 extension is now authorized by the user. It is a separate development experiment; the retained 30 October WireGuard VDI, memory core and captures remain unchanged. It does not complete the held-out lifecycle matrix or prove cryptographic security.

**Execution update:** [The 3 November guest pilot completed](../results/rosenpass-20261103-234948/pilot-findings.md). All 16 file hashes match, the initial hybrid gate precedes the first WG handshake, HTTP/DNS succeeds and a second installed PSK epoch is observed after 130.364682 seconds. The instructions below reproduce the pilot; no rerun is needed merely to demonstrate the saved result.

## Pinned implementation

The pilot uses core **Rosenpass v0.2.3**, commit `512fe426be9281366d92a910d391fe8ddd72bd10`, with native WireGuard PSK delivery. The core binary, not the `rp` frontend, is used. See [primary-source research](rosenpass-research.md) for verified CLI syntax, rotation constants and release-specific limitations. The [first preparation attempt](../results/rosenpass-preflight-20261103-233839/findings.md) exposed an overly broad asset selector, which is fixed; it did not start a network run.

[prepare-rosenpass.py](../scripts/prepare-rosenpass.py) resolves the exact tag through the official GitHub API, verifies its full commit, selects the native `rosenpass-x86_64-linux-0.2.3.tar` asset confirmed by the guest metadata, records that metadata, checks asset size and any available expected SHA-256, and extracts only the regular Rosenpass ELF executable. It records the executable hash and checks `--version`. It stops on absent/duplicate native assets or a checksum/version mismatch. No checksum is guessed.

If GitHub provides no archive digest and no independently obtained checksum is supplied, the observed SHA-256 is recorded as provenance; independent publisher-signature verification is not claimed. The official HTTPS release/tag is the download trust source. In the completed run, the native archive's SHA-256 matched GitHub's published digest and the binary ran as version 0.2.3; see its preserved tool provenance.

## Run from Windows

Use the Ubuntu VM's current SSH IP; it can change when DHCP renews. The VM needs SSH, sudo, Python 3, iproute2, WireGuard kernel support/tools, and outbound HTTPS to GitHub. The existing Ubuntu namespace pilot demonstrated WireGuard support. Run from a PowerShell terminal in the project folder:

```powershell
$UbuntuVmIp = Read-Host 'Ubuntu VM SSH IP address'
& '.\scripts\Get-RosenpassPilot.ps1' -VmHost $UbuntuVmIp -ObserveSeconds 180
```

The helper uploads three Python scripts, prepares the pinned tool in a fresh VM `/tmp` directory, and runs the isolated experiment. SSH/sudo can prompt several times. Enter passwords locally only. A successful result ends with:

```text
Rosenpass evidence: <project>\vm-data\wg-rosenpass-<timestamp> (verified ... hashes)
```

The observation window starts after setup and workload verification. Default success requires **at least two distinct matched PSK epochs**, including the first exchange. A timeout or process failure preserves a diagnostic bundle marked failed; do not relabel it successful. A short smoke test can explicitly request `-ObserveSeconds 30 -MinEpochs 1`; that tests initial integration only and cannot validate rotation.

If copying fails after collection, preserve the run ID and recover it with:

```powershell
$UbuntuVmIp = Read-Host 'Ubuntu VM SSH IP address'
& '.\scripts\Get-RosenpassPilot.ps1' -VmHost $UbuntuVmIp -CopyOnly -ExistingRun '<timestamp>'
```

The VM's `/tmp/wg-rosenpass-<timestamp>` must still exist. Recovered copies go under `vm-data/preserved/` to avoid overwriting an incomplete local copy. The transfer step changes source ownership/ctime to grant the SSH account access and records it in `transfer.json`.

## What the runner does

[run-rosenpass-netlab.py](../scripts/run-rosenpass-netlab.py) reuses the existing capture and synthetic workload helpers but creates new uniquely named `wr-c-*` / `wr-s-*` namespaces and veth devices. No persistent WireGuard configuration or host routing is changed.

| Role | Client | Server |
| --- | --- | --- |
| Underlay | `172.31.254.1/30` | `172.31.254.2/30` |
| Rosenpass UDP listener | `172.31.254.1:9999` | `172.31.254.2:9999` |
| WireGuard UDP listener | `172.31.254.1:51821` | `172.31.254.2:51820` |
| Tunnel address | `10.239.0.1/32` | `10.239.0.2/32` |

Ports are explicit lab choices, separate from any `rp` frontend convention. Same namespace IPs as the earlier WireGuard pilot support comparison; the VM's current LAN IP is still a separate observation.

The runner:

1. Captures the client underlay and generates separate WireGuard and Rosenpass identities. Private files and PSK outputs live in a private temporary `/run` directory and are excluded from the export.
2. Starts the Rosenpass responder, then initiator, with both `outfile` and native `wireguard` output directives.
3. Requires both processes' `exchanged` notifications, equal decoded 32-byte outputs, and both native WireGuard installed PSKs equal to those outputs. Sensitive runtime queries are compared transiently in memory; secret values/fingerprints are not exported. Stale notifications, partial writes and asynchronous delivery must not pass this gate.
4. Requires no previous WireGuard handshake, then brings the WG interfaces up and corroborates a fresh handshake at both endpoints. This establishes that the initial tunnel succeeded after the Rosenpass-delivered PSK gate.
5. Verifies the same 1,024-byte HTTP payload and DNS workload used in the baseline pilot.
6. Prints `MEMORY_CAPTURE_WINDOW_OPEN`, observes the requested interval, and records later distinct PSKs only when both exchanged outputs and native installations match. Later installation does not prove an already established WG session immediately used the newest PSK.
7. Saves public runtime state, capture, public keys, logs, ground truth and hash manifest, then stops processes and removes only namespaces/interfaces it created. Temporary private files are removed after processes stop; secure physical erasure and absence from swap/RAM are not claimed.

## Optional matching live state and RAM

For a memory checkpoint, use a second PowerShell window. When the pilot prints `MEMORY_CAPTURE_WINDOW_OPEN`, run:

```powershell
& '.\scripts\Capture-UbuntuVmCore.ps1'
$UbuntuVmIp = Read-Host 'Ubuntu VM SSH IP address'
& '.\scripts\Get-UbuntuLive.ps1' -VmHost $UbuntuVmIp
```

This adds a new approximately 4 GiB guest-memory core. It does not alter the retained original core. Namespace-aware live collection can observe the new `wr-*` interfaces. Match all acquisition times to the new run, allowing for the still-unmeasured host/guest clock offset. RAM is private evidence and may contain all lab secrets.

## Review and comparison

The returned bundle contains `ground-truth.json`, `manifest.json`, `traffic.pcap`, tool provenance/release metadata, both Rosenpass public keys, public WG configuration, workload/DNS records and process logs. Check:

- `status` is `complete`, not merely that a folder exists.
- `hybrid_psk_gate_passed` precedes the first corroborated WG handshake and workload events.
- `matched_psk_epochs` is at least two for the default rotation pilot.
- The equality/installation checks are true and no private-key/PSK files were exported.
- PCAP/workload/file hashes match their manifests.

In Wireshark, inspect `udp.port == 9999` for the instrumented Rosenpass path and `wg` on explicitly decoded UDP ports 51820/51821 for WireGuard. UDP port membership alone does not authenticate Rosenpass messages. The existing `wgforensic` PCAP parser does not decode the Rosenpass protocol; keep native daemon observations and packet context as a separate evidence family.

For a comparable artifact study, use a fresh plain-WireGuard control with the same workload, logging and observation window. The retained October case is a development reference; differences from it are exploratory, not a controlled causal estimate. Do not add this pilot as a completed row of the held-out 30-run register.

Current verification: the PowerShell wrapper parses, Python scripts compile/help works, four gate tests cover missing installation/stale/partial/complete keys and two regressions distinguish native/OCI release assets. The full suite has 18 passes and one permission-related skip. The real Linux guest run now independently supplies execution and rotation evidence; [its verification summary](../results/rosenpass-20261103-234948/pilot-verification.json) records the measured results and limits.
