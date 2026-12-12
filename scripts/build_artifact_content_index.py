"""Summarize observed contents of each indexed artifact without exporting secrets."""

from __future__ import annotations

import collections
import csv
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results/complete-artifact-report-20261112"
PATHS = OUT / "artifact-paths.csv"
DISK = {r["run_id"]: r for r in json.loads(
    (ROOT / "results/formal-disk-analysis-v1/observations.json").read_text(encoding="utf-8-sig"))["rows"]}
ROSEN = json.loads((ROOT / "results/rosenpass-20261103-234948/pilot-verification.json")
                   .read_text(encoding="utf-8-sig"))


def text(path: Path, cap: int = 3_000_000) -> str:
    if not path.exists() or path.stat().st_size > cap:
        return ""
    return path.read_text(encoding="utf-8-sig", errors="replace")


def json_file(path: Path) -> dict | list:
    return json.loads(text(path))


def nlines(value: str) -> int:
    return len([line for line in value.splitlines() if line.strip()])


def short_key(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()[:12]


def config(path: Path) -> str:
    value = text(path)
    if not value:
        return "empty config export"
    permitted = {}
    for line in value.splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        k, v = [part.strip() for part in line.split("=", 1)]
        if k in ("Address", "AllowedIPs", "Endpoint", "PersistentKeepalive"):
            permitted[k] = v
    interface = value.split("[Peer]", 1)[0]
    own_key = ("private key removed; no own public key" if "public key unavailable" in interface else
               "public-key substitute" if re.search(r"(?m)^PublicKey\s*=.*$", interface) else
               "no interface key field")
    return (f"redacted [Interface]/[Peer]; {own_key}; "
            + "; ".join(f"{k}={v}" for k, v in permitted.items()))


def live_description(name: str, path: Path) -> tuple[str, str]:
    value = text(path)
    if name.endswith(".error.txt") or name.endswith("-error.txt"):
        return (("empty stderr" if not value else
                 "command unavailable: wg not found" if "wg: command not found" in value else
                 f"nonempty command stderr ({nlines(value)} line(s))"),
                "collection status; not a positive VPN artifact")
    if name in ("acquisition-start-utc.txt", "acquisition-end-utc.txt", "clock-utc.txt"):
        return (f"guest UTC string: {value.strip()}", "time context; second-resolution source")
    if name == "uname.txt":
        return (f"kernel: {value.split()[2] if len(value.split()) > 2 else value.strip()}",
                "OS/kernel context")
    if name == "wg-interfaces.txt":
        return ("interface wg0 listed" if "wg0" in value.split() else "empty interface list",
                "live interface state at this checkpoint")
    if name == "wireguard-links.txt":
        return ("wg0 WireGuard link details present" if "wg0" in value else "no WireGuard link lines",
                "live link state; no historical activity inference")
    if name == "wg-public-key.txt":
        lines = [x.strip() for x in value.splitlines() if x.strip()]
        return ((f"{len(lines)} public key(s): {short_key(lines[0])}" if lines else "empty public-key output"),
                "public identifier only; no private key")
    if name == "wg-endpoints.txt":
        fields = [line.split("\t") for line in value.splitlines() if line.strip()]
        endpoints = [f[-1] for f in fields if len(f) > 1]
        return (f"{len(endpoints)} peer endpoint(s): {', '.join(endpoints)}" if endpoints else "empty endpoint output",
                "endpoint observed at collection; may change with roaming/NAT")
    if name == "wg-latest-handshakes.txt":
        epochs = [line.split("\t")[-1] for line in value.splitlines() if "\t" in line]
        return (f"{len(epochs)} peer record(s); Unix seconds: {', '.join(epochs)}" if epochs
                else "empty handshake output", "runtime timestamp; endpoint corroboration required")
    if name == "wg-transfer.txt":
        values = [line.split("\t")[-2:] for line in value.splitlines() if len(line.split("\t")) >= 3]
        return (f"{len(values)} peer record(s); received/sent bytes: {values[0][0]}/{values[0][1]}"
                if values else "empty transfer output", "runtime counters, not payload contents")
    if name == "interface-addresses.json":
        try:
            interfaces = json.loads(value)
            if isinstance(interfaces, list):
                pairs = [f"{x.get('ifname')}=" + ",".join(a.get("local", "") for a in x.get("addr_info", [])
                             if a.get("family") == "inet") for x in interfaces
                         if x.get("ifname") in ("wg0", "enp0s8", "enp0s9")]
                return (f"{len(interfaces)} interfaces; " + "; ".join(pairs),
                        "local tunnel/underlay addresses, not public NAT address")
        except ValueError:
            pass
        return ("interface-address JSON unreadable or unexpected", "collection format check")
    if name == "routes.json":
        try:
            routes = json.loads(value)
            wg = [x.get("dst", "") for x in routes if isinstance(x, dict) and x.get("dev") == "wg0"]
            return (f"{len(routes)} routes; wg0 destinations: {','.join(wg) if wg else 'none'}",
                    "routing state at acquisition")
        except ValueError:
            return ("route JSON unreadable", "collection format check")
    if name == "udp-sockets.txt":
        return (f"{max(0, nlines(value) - 1)} socket row(s); "
                f"51820 text present={':51820' in value}",
                "socket listing; absence does not exclude kernel WireGuard socket")
    if name == "journal-wireguard.txt":
        return (f"{nlines(value)} relevant journal line(s); "
                f"module-load text={bool(re.search(r'wireguard.*loaded', value, re.I))}; "
                f"wg0-device text={'new WireGuard device' in value}",
                "historical log context, not current tunnel state")
    if name == "network-namespaces.txt":
        return (f"{nlines(value)} namespace name(s)", "namespace inventory only")
    return (f"{path.stat().st_size} bytes of live collection output", "see source manifest and acquisition method")


def export_description(guest: str, path: Path) -> tuple[str, str]:
    if guest == "/etc/wireguard/wg0.conf":
        return config(path), "configuration; activation requires separate evidence"
    if guest == "/var/lib/dpkg/status":
        value = text(path)
        block = re.search(r"(?ms)^Package:\s*wireguard-tools\s*\n(.*?)(?=\n\n|\Z)", value)
        installed = bool(block and re.search(r"(?m)^Status:\s*install ok installed\s*$", block.group(0)))
        version = re.search(r"(?m)^Version:\s*(\S+)", block.group(0)) if block else None
        return (f"wireguard-tools stanza present={bool(block)}; installed={installed}; "
                f"version={version.group(1) if version else 'none'}",
                "current package database state at export")
    if guest in ("/var/log/dpkg.log", "/var/log/apt/history.log"):
        value = text(path)
        mentions = [x for x in value.splitlines() if "wireguard-tools" in x.lower()]
        installs = sum(bool(re.search(r"\binstall\b", x, re.I)) for x in mentions)
        purges = sum(bool(re.search(r"\bpurge\b", x, re.I)) for x in mentions)
        return (f"{len(mentions)} WireGuard-tools line(s); install text={installs}; purge text={purges}",
                "historical package actions; not proof of current state")
    if guest == "/etc/timezone":
        return (f"timezone file: {text(path).strip()}", "time interpretation context")
    if guest.startswith("/usr/share/zoneinfo/"):
        return (f"{path.stat().st_size}-byte binary timezone rules", "time conversion context")
    if guest == "journalctl":
        value = text(path)
        return (f"{nlines(value)} selected WireGuard-related log line(s)",
                "filtered/redacted journal export; may omit other events")
    return (f"{path.stat().st_size}-byte exported source", "consult export-manifest transformations")


def small_json_description(name: str, path: Path) -> tuple[str, str]:
    try:
        data = json_file(path)
    except (ValueError, UnicodeError):
        return ("JSON unreadable or unavailable", "inspect source safely")
    if not isinstance(data, dict):
        return (f"JSON {type(data).__name__}", "structured source")
    if name == "client-setup.json":
        return (f"package={data.get('wireguard_package')}; config={data.get('config_path')}; "
                f"wg0-before-start={data.get('client_wg_interface_present')}",
                "client setup record; not an independent packet witness")
    if name == "client-handshake.json":
        return (f"interface={data.get('interfaces')}; endpoint recorded={bool(data.get('endpoints'))}; "
                f"last-handshake recorded={bool(data.get('latest_handshakes'))}; "
                f"app-started={data.get('application_workload_started')}",
                "client runtime witness")
    if name == "client-workload.json":
        return (f"HTTP bytes={data.get('http_response_bytes')}; DNS {data.get('dns_query')}="
                f"{data.get('dns_answer')}; payload SHA-256={data.get('http_payload_sha256')}",
                "client application observation; compare peer witness")
    if name == "peer-activation.json":
        return (f"peer wg interfaces={data.get('wg_interfaces')}; "
                f"handshake before client start={data.get('wg_latest_handshakes', '').split(chr(9))[-1]}",
                "peer setup witness")
    if name == "peer-state.json":
        return (f"peer interfaces={data.get('interfaces')}; tunnel IP={data.get('tunnel_ip')}; "
                f"endpoint/handshake/counters recorded={all(k in data for k in ('endpoints','latest_handshakes','transfer'))}",
                "peer runtime witness; outside analyzer input")
    if name == "lifecycle-action.json":
        before, after = data.get("before", {}), data.get("after", {})
        return (f"action={data.get('scenario_id')}; success={data.get('success')}; "
                f"wg0 {before.get('wg0_link_present')}->{after.get('wg0_link_present')}; "
                f"config {before.get('file_presence', {}).get('/etc/wireguard/wg0.conf')}"
                f"->{after.get('file_presence', {}).get('/etc/wireguard/wg0.conf')}",
                "instrumented action record; evaluator-only")
    if name.startswith("clock-") or name.startswith("peer-clock-"):
        samples = data.get("samples", [])
        best = next((x for x in samples if x.get("sample") == data.get("shortest_round_trip_sample")), {})
        return (f"{len(samples)} clock samples; best guest-minus-host={best.get('guest_minus_host_ms')} ms; "
                f"half-RTT bound={best.get('half_round_trip_bound_ms')} ms",
                "host/guest clock check; does not anchor VirtualBox PCAP seconds")
    if name.startswith("capture"):
        return (f"trace {data.get('trace_start_utc')} to {data.get('trace_stop_utc')}; "
                f"NIC={data.get('nic_number')}; bytes={data.get('pcap_bytes')}",
                "capture provenance, not packet content")
    if name == "verification.json":
        checks = data.get("checks", {})
        return (f"{sum(v is True for v in checks.values())}/{len(checks)} checks passed; "
                f"scenario={data.get('scenario_id')}",
                "run acceptance record, not a new independent observation")
    if name == "run-manifest.json":
        return (f"scenario={data.get('scenario_id')}; status={data.get('status')}; "
                f"post-snapshot={data.get('post_snapshot_uuid')}; "
                f"subsecond-qualified={data.get('subsecond_timing_qualified')}",
                "run provenance and declared limits")
    if name == "disk-chain.json":
        return (f"snapshot={data.get('snapshot_uuid')}; "
                f"{len(data.get('chain_root_to_snapshot', []))} parent VDI layers",
                "post-run disk source; file contents separately examined")
    if name == "ground-truth-manifest.json":
        return (f"evaluator_only={data.get('evaluator_only')}; "
                f"{len(data.get('sources', []))} referenced truth/witness files",
                "excluded from frozen analyzer inputs")
    if name == "stimulus.json":
        return (f"{data.get('protocol')} to {data.get('destination_ip')}:"
                f"{data.get('destination_port')}; expected WireGuard={data.get('expected_wireguard')}",
                "negative-control stimulus, evaluator-only")
    if name in ("ready.json", "summary.json"):
        if name == "summary.json":
            counts = data.get("counts", {})
            return (f"HTTP GET={counts.get('http_get')}; DNS query={counts.get('dns_query')}; "
                    f"payload bytes={data.get('workload_bytes')}",
                    "peer application witness")
        return (f"peer readiness record; keys={','.join(sorted(data))}", "peer collection control")
    return (f"structured JSON with fields: {', '.join(list(data)[:8])}", "see source record")


def describe(row: dict[str, str]) -> tuple[str, str]:
    view, name = row["view"], Path(row["artifact"]).name
    path = Path(row["host_path"])
    if view == "manifest":
        data = json_file(path)
        if isinstance(data, dict) and isinstance(data.get("files"), list):
            return (f"{len(data['files'])} listed source file(s) with recorded hashes and sizes",
                    "bundle integrity and source-to-export provenance")
        return (f"manifest fields: {', '.join(list(data)[:8])}",
                "acquisition metadata and recorded hashes")
    if view in ("live", "october-live"):
        return live_description(name, path)
    if view == "live-export":
        return export_description(row["guest_path"], path)
    if view == "post-snapshot-file":
        obs = DISK[row["run_id"]]["observations"][row["guest_path"]]
        if not obs["present"]:
            return ("absent from targeted current allocated ext4 file lookup",
                    "does not exclude deleted/unallocated copies")
        if name == "status":
            return (f"current status file; wireguard-tools installed={obs.get('wireguard_tools_installed')}; "
                    f"size={obs.get('bytes')}; SHA-256 matches post export={obs.get('matches_live_export_source')}",
                    "post-mortem current package state")
        return (f"current allocated file; size={obs.get('bytes')}; "
                f"SHA-256 matches post export={obs.get('matches_live_export_source')}",
                "post-mortem bytes; historical/current meaning depends on source file")
    if view == "post-snapshot-layer":
        return (f"{row['bytes_recorded']}-byte VDI layer; SHA-256 in disk-chain.json",
                "one layer of four-layer powered-off snapshot chain")
    if view == "network":
        run = row["run_id"]
        verification = json_file(ROOT / "results/lifecycle-study" / run / "verification.json")
        key = "after_restart_capture" if name == "outer-after-restart.pcap" else "main_capture"
        capture = verification.get(key) or {}
        counts = capture.get("wireguard_types", {})
        return (f"WG initiation={counts.get('initiation', 0)}, response={counts.get('response', 0)}, "
                f"keepalive={counts.get('keepalive', 0)}, nonempty transport={counts.get('transport', 0)}",
                "outer packet structure only; capture clock lacks absolute UTC anchor")
    if view == "capture-stub":
        return (f"{path.stat().st_size}-byte pcap header left at outer.pcap after restart",
                "not a scored segment; first S4b segment is outer-before-restart.pcap")
    if view == "memory":
        return ("4,317,911,596-byte VirtualBox ELF guest-memory core; static and first-session "
                "receiving-key locations validated in separate analyses",
                "restricted source; no raw keys/plaintext in report")
    if view == "october-network":
        return ("plain-WG pilot PCAP: 2 initiations, 2 responses, 3 keepalives, 13 nonempty transport",
                "outer packet view; first session later decrypted from matched core")
    if view == "october-post":
        return ("19,760,414,720-byte offline VDI; selected ext4 extraction found package records, "
                "empty /etc/wireguard and persisted /tmp pilot/live copies",
                "7-Zip header and journal integrity qualifications apply")
    if view == "rosenpass-pilot":
        if name.endswith(".rosenpass.public"):
            return (f"{row['bytes_recorded']}-byte Rosenpass public identity", "public key, not PSK")
        if name.endswith(".rosenpass.stdout.log"):
            value = text(path)
            return (f"{value.count('exchanged')} exchanged notification(s); "
                    f"{value.count('stale')} stale notification(s)",
                    "process notification; endpoint PSK checks are separate")
        if name.endswith(".rosenpass.stderr.log") or name.startswith("_"):
            return (f"{nlines(text(path))} log line(s)", "empty log is limited negative evidence")
        if name == "traffic.pcap":
            counts = ROSEN["wg_counts"]
            return (f"WG init={counts['initiation']}, response={counts['response']}, "
                    f"keepalive={counts['keepalive']}, transport={counts['transport']}; "
                    f"UDP/9999 datagrams={ROSEN['rosenpass_port_packets']}",
                    "Rosenpass port association; no Rosenpass protocol decryption")
        if name == "wg-lab.conf":
            return config(path), "synthetic public-key config export, not a PSK source"
        if name == "ground-truth.json":
            data = json_file(path)
            return (f"{len(data.get('events', []))} controlled event(s); "
                    f"matched PSK epochs={data.get('matched_psk_epochs')}",
                    "guest-generated ground truth, excluded from analyzer input")
        if name == "dns-events.jsonl":
            events = [json.loads(x) for x in text(path).splitlines() if x.strip()]
            first = events[0] if events else {}
            return (f"{len(events)} DNS query event(s); query={first.get('query')}; "
                    f"sender={first.get('sender')}; no answer field",
                    "query-side application witness; answer is in controlled ground truth")
        if name == "workload.bin":
            return (f"{row['bytes_recorded']}-byte controlled HTTP payload", "known lab payload, not VPN native file")
        if name == "tool-provenance.json":
            data = json_file(path)
            return (f"Rosenpass tool provenance; fields={','.join(list(data)[:6])}",
                    "tool/version/hash record")
        if name == "official-release.json":
            return ("saved official release metadata", "same-source release digest, not signature proof")
        return (f"{row['bytes_recorded']}-byte Rosenpass pilot source", "see source manifest")
    if view == "peer-witness":
        if name == "events.jsonl":
            events = [json.loads(x) for x in text(path).splitlines() if x.strip()]
            return (f"{len(events)} event(s): " + ", ".join(x.get("event", "") for x in events),
                    "controlled peer application ground truth")
        if name == "workload.bin":
            return (f"{row['bytes_recorded']}-byte controlled workload; "
                    f"SHA-256={row['sha256_recorded']}",
                    "known payload witness, not decrypted outer traffic")
        if name == "manifest.sha256":
            return (f"{nlines(text(path))} file hash line(s)", "peer bundle integrity record")
        if name == "worker.pid":
            return ("peer worker PID marker", "process control, not VPN proof")
        if name == "stop":
            return ("peer worker stop marker", "process control")
        if name == "stdout.log":
            return (f"{nlines(text(path))} worker stdout line(s)", "peer workload context")
    if view in ("provenance", "evaluator-only", "clock", "lifecycle-action", "peer-witness"):
        if name.endswith(".json"):
            return small_json_description(name, path)
        if name.endswith(".pcap"):
            return (f"{row['bytes_recorded']}-byte PCAP", "inspect matching capture and verification records")
        if name == "post-snapshot.txt":
            match = re.search(r"UUID:\s*([0-9a-f-]{36})", text(path), re.I)
            return (f"post-run VirtualBox snapshot UUID: {match.group(1) if match else 'unparsed'}",
                    "snapshot locator, not disk content")
        if name.startswith("vbox-") and name.endswith(".txt"):
            value = text(path)
            fields = {key: match.group(1) for key in ("name", "UUID", "VMState")
                      if (match := re.search(rf'(?m)^{key}="([^"]+)"', value))}
            return ("VirtualBox machine-readable VM metadata: " + "; ".join(
                f"{key}={value}" for key, value in fields.items()),
                "VM identity and state context, not guest VPN proof")
        if name == "run-notes.md":
            return (f"{nlines(text(path))} lines of run operator notes", "method/deviation context")
        if name == "review.md":
            return (f"{nlines(text(path))} lines of later case review and qualifications",
                    "later interpretation; acquisition hashes remain separate")
        if name == "reboot-command.txt":
            return ("guest reboot broadcast and SSH disconnect recorded",
                    "S4a reboot action context; new boot ID verified separately")
        if name == "apt-purge.log":
            return (f"{nlines(text(path))} apt purge output line(s)", "S5b package removal action log")
        return (f"{row['bytes_recorded']}-byte {name} source", "provenance/control material")
    return (f"{row['bytes_recorded']}-byte indexed artifact", "source evidence")


with PATHS.open(newline="", encoding="utf-8") as source:
    paths = list(csv.DictReader(source))
output = []
for row in paths:
    observed, supports = describe(row)
    output.append({**row, "observed_content": observed, "interpretation": supports})
target = OUT / "artifact-content-index.csv"
with target.open("w", newline="", encoding="utf-8") as handle:
    writer = csv.DictWriter(handle, fieldnames=list(output[0]))
    writer.writeheader()
    writer.writerows(output)

formal_live = [r for r in output if r["view"] == "live"]
main_names = {"wg-interfaces.txt", "interface-addresses.json", "routes.json",
              "wg-latest-handshakes.txt", "wg-transfer.txt"}
live_views = {}
for row in formal_live:
    if row["artifact"] in main_names:
        bundle = str(Path(row["host_path"]).parent)
        live_views.setdefault(bundle, {})[row["artifact"]] = row["observed_content"]
overview = {
    "indexed_rows": len(output),
    "formal_live_checkpoints": len(live_views),
    "formal_live_wg0_listed": sum("interface wg0 listed" == x.get("wg-interfaces.txt")
                                  for x in live_views.values()),
    "formal_live_wg0_routes": sum("wg0 destinations: none" not in x.get("routes.json", "")
                                  for x in live_views.values()),
    "redacted_config_exports": sum(r["view"] == "live-export" and
                                   r["guest_path"] == "/etc/wireguard/wg0.conf" for r in output),
    "rosenpass_source_files": sum(r["view"] == "rosenpass-pilot" for r in output),
    "error_file_rows": sum(r["view"] == "live" and r["artifact"].endswith(".error.txt") for r in output),
    "error_file_rows_nonempty": sum(r["view"] == "live" and r["artifact"].endswith(".error.txt")
                                    and "empty stderr" not in r["observed_content"] for r in output),
}
(OUT / "content-overview.json").write_text(json.dumps(overview, indent=2) + "\n", encoding="utf-8")
print(json.dumps(overview, indent=2))
print(target)
