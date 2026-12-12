# WireGuard forensic lab protocol

Status: **N0/N1/S0/S1/S2 controlled rehearsals completed; the 30-run lifecycle matrix remains.** The [rehearsal summary](../results/lifecycle-rehearsal/rehearsal-summary.md) records verified checkpoints and limitations. The SSH-enabled v2 baseline was preserved; [v3](../results/formal-preflight/baseline-v3-verification.md) freezes automatic APT actions and passed a [14/14 host preflight](../results/formal-preflight/preflight-20261109-120409.json). A short-window clock-readiness check passed after Windows Time resynchronization. No VM image, TShark installation, disk evidence, or PCAP dataset was present in the workspace when planning began on 26 October 2026. The [network pilot](../results/ubuntu-netlab-20261027-000106/pilot-findings.md) and [offline VDI pilot](../results/ubuntu-offline-disk-20261026-171338/pilot-findings.md) provide exploratory evidence. The [controlled-study walkthrough](controlled-linux-study-walkthrough.md) gives concrete baseline, rehearsal and 30-run steps. Freeze the scoring rules before any study results are scored.

## Roles and topology

Use three independently controlled roles: a Linux client under investigation, a WireGuard peer/server hosting synthetic DNS/HTTP/file-transfer workloads, and an external packet/acquisition collector. Capture the outer UDP path and log server-side actions independently from the client evidence. Keep the client and peer on an isolated lab network. Do not feed server logs, stimulus logs, or ground-truth labels into `wgforensic` during blind evaluation.

Before the pilot, run the read-only [inventory script](../scripts/inventory-linux.sh) on the Ubuntu VM and save its output in the private lab record. It reports versions, package and filesystem metadata, service configuration, and public runtime identifiers; it does not request private or preshared keys. Record the VM's SSH connection method and whether commands such as `journalctl` need extra privileges.

If direct SSH is unavailable, copy [the pilot exporter](../scripts/export-ubuntu-pilot.py) into the VM and run it with Python 3, choosing a fresh output folder. It reads relevant files and journal records without changing the WireGuard configuration. It replaces private keys with derived public keys when `wg pubkey` is available, removes hook commands, and redacts preshared keys. Transfer its `evidence/` folder and `export-manifest.json` into the workspace for a pilot run. **This transformed bundle is not a disk image and must not be used to measure deleted-file recovery or persistence.** Inspect it before sharing because unrelated package/journal metadata can still be sensitive.

The installed-only Ubuntu VM can run an isolated [network-namespace pilot](../scripts/run-ubuntu-netlab.py) without needing a second VM. It creates temporary client/peer namespaces, captures outer UDP packets, performs a keepalive-triggered handshake, then transfers a synthetic HTTP file and DNS answer through the tunnel. It records both endpoints' handshake state and transfer counters plus application responses in a separate `ground-truth.json`. This tests the packet parser and S1/S2 interpretations, but it does not produce a client disk image or evaluate lifecycle persistence. Record the actual Ubuntu kernel and tool versions in the pilot report after this script runs.

| Component | Version/build or setting | Evidence source |
| --- | --- | --- |
| Hypervisor and snapshot method | Controlled VM uses VirtualBox 7.2.22; formal client baseline is powered-off `baseline-pre-wireguard-v3-frozen-apt`, UUID `d136ee20-41b8-4c48-98f7-f6700fb2500a`, child of SSH-enabled v2. Separate October development VM used 7.1.8. | [Baseline status](../results/lifecycle-rehearsal/baseline-status.md), [v3 record](../results/formal-preflight/baseline-v3.json) |
| Client distribution, kernel, filesystem, logging mode | Ubuntu 24.04 LTS, kernel 6.8.0-31-generic, ext4 root on LVM. V3 has stock main journald config with no active `Storage=` assignment, `ForwardToSyslog=yes` drop-in, and 36 persistent journal files after reboot. Automatic APT timers are disabled and periodic actions set to `0`. | [V3 verification](../results/formal-preflight/baseline-v3-verification.md) |
| WireGuard client/server builds and tunnel configuration | Client installs `wireguard-tools` 1.0.20210914-1ubuntu4 per run; peer uses an existing persistent key with host-only underlay `192.168.56.20/24` | S0 package export, [peer record](../results/lifecycle-rehearsal/peer-prep-20261108-231349.json) |
| Collector OS, capture tool, snap length, and interface | Windows host with VirtualBox NIC 2 trace on client host-only adapter; exact PCAP snap length/version must be recorded before formal runs | Rehearsal capture manifests |
| Python, `wgforensic`, optional TSK/journal packages | Host Python 3.12; `wgforensic` prototype; optional TSK packages absent | Host inventory and package manifest |
| Clock source and observed maximum offset | After Windows Time resync, v2 short-window check: host Leap 0/Stratum 5; client guest-minus-host -476.080 to -467.483 ms (shift 8.597 ms); peer -500.511 to -499.301 ms (shift 1.210 ms). Repeat synchronization and offset checks per run. | [v2 clock record](../results/lifecycle-rehearsal/clock-stability-20261109-110300/clock-stability-summary.json) |
| Workload size, duration, ports, and acquisition delay | Rehearsal payload 1,024 bytes; WG UDP 51820, HTTP 18080, DNS 15353; 60-second observation after action. Formal acquisition delay remains to be frozen. | S1 and S2 rehearsal scripts |
| Disk allocation, discard/TRIM, and encryption settings | Dynamic 126,976 MiB VDI, 18,647 MiB allocated at earlier acquisition; VDI encryption disabled. V3 guest `lsblk -D` reports root LV and virtual `sda` `DISC-MAX 0B`; record this as observed capability, not a deletion-recovery guarantee. | `VBoxManage showmediuminfo`, [v3 verify record](../results/formal-preflight/baseline-v3-20261109-115954/verify.json) |

## Run sequence

1. Assign a unique `run_id`, scenario label, and repetition number. Record the VM baseline snapshot and hashes of the configuration and workload files. Start the collector before any tunnel action and record its clock relative to the client and server.
2. Restore the baseline independently for each run. Apply only the scenario's documented setup and action. S0 installs/configures without activation; S1 induces a handshake via a known keepalive or controlled probe without an application workload; S2 runs the known workloads; S3/S4a/S4b/S5a/S5b replay S2 before their final lifecycle action. N0 has no WireGuard, and N1 contains unrelated UDP traffic, including the chosen tunnel port.
3. Record action timestamps outside the system under investigation. The server records whether the application request actually arrived, its path/type, and byte count. The collector records outer packet timestamps. When measuring endpoint handshake state, record the collection command, privilege, time, and any change it caused.
4. Acquire at the predefined checkpoint, documenting whether the source was live, frozen, cleanly shut down, or crash consistent. For S4a and S4b, acquire after restart as stated. For persistence comparisons, also retain a matched before-action checkpoint. Preserve the original evidence and analyze a working copy.
5. Calculate SHA-256 for each image or capture and for extracted files that enter the analysis. Record acquisition and transfer times, tool versions, source/destination paths, hashes, permissions, and any warnings. Do not silently replace a failed run; retain it with an invalid/incomplete status and reason.
6. Verify the independent availability of each artifact instance by an examiner using documented manual tools. Keep these labels separate from the parser-development fixtures. Freeze the scoring rules and tool release before opening held-out evaluation runs.

The minimum exploratory matrix has ten conditions × three independent runs = **30 Linux runs** for one pinned logging configuration. Record routine/default journald and instrumented persistent/debug logging as separate configurations. Keep the pilot and parser-development runs outside the held-out evaluation set. Three repetitions describe observed variation; they do not support broad prevalence claims.

The [run register](../results/run-register.csv) contains the 30 intended case IDs with `planned` status. Change a row to `collected`, `invalid`, or `excluded` only after saving its run manifest and evidence references; keep failed runs visible. The Ubuntu offline disk pilot has its own result folder and is not a row in that register.

## Acquisition safeguards and interpretation

- Avoid running analyst commands on the target before taking a disk snapshot unless the condition explicitly tests live collection. Record any collector-induced artifacts.
- A copied binary journal from a running system can be inconsistent. Compare parser output with `journalctl` on a separate working copy; keep parse failures and compressed-object gaps visible.
- Retention after deletion depends on filesystem, journal policy, discard/TRIM, time delay, and subsequent writes. Record these factors for each run; a missing file is not evidence that it never existed.
- Store original timestamp values and measured clock offsets. Do not align clocks by silently rewriting evidence times.
- Capture truncated packets, unknown protocols, and packet loss in the run manifest. A negative packet result from a partial capture is inconclusive.
- Keep private keys and preshared keys in a restricted lab location. Share redacted exports and deliberately public synthetic fixtures only.

## Run manifest template

Create one manifest per run with these fields; maintain the independent event rows defined in [evidence-rules.md](evidence-rules.md):

```json
{
  "run_id": "linux-S1-01",
  "scenario_id": "S1",
  "replicate": 1,
  "status": "planned",
  "vm_snapshot_id": null,
  "logging_mode": "default",
  "client_clock_offset_ms": null,
  "server_clock_offset_ms": null,
  "collector_clock_offset_ms": null,
  "action_start_utc": null,
  "acquisition_time_utc": null,
  "acquisition_state": null,
  "workload_specification": null,
  "image_sha256": null,
  "pcap_sha256": null,
  "tool_versions": {},
  "notes": []
}
```

S6 has a linked development acquisition with explicit memory interpretation limits. The user requested S7 on 3 November; the [pinned Rosenpass protocol](rosenpass-pilot.md) and [source research](rosenpass-research.md) define that separate development pilot. [The 3 November S7 run](../results/rosenpass-20261103-234948/pilot-findings.md) completed initial PSK installation, a WireGuard handshake, HTTP/DNS and a later installed PSK epoch. It remains outside the held-out lifecycle matrix and has no matched Rosenpass RAM or offline disk checkpoint. Windows results require the same scenario semantics, collection times, controls, and acquisition manifest before an OS comparison is made.
