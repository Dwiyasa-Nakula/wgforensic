#!/usr/bin/env python3
"""Verify copied lifecycle rehearsal evidence without changing originals."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / "wgforensic"))
from wgforensic.pcap import _wireguard, iter_udp  # noqa: E402


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def checked_child(root: Path, relative: str) -> Path:
    candidate = (root / relative).resolve()
    if not candidate.is_relative_to(root.resolve()):
        raise ValueError(f"Manifest path escapes bundle: {relative}")
    return candidate


def verify_manifest(root: Path, name: str, path_field: str, hash_field: str) -> dict:
    manifest = json.loads((root / name).read_text(encoding="utf-8-sig"))
    checked = 0
    failures = []
    for item in manifest["files"]:
        relative = item.get(path_field)
        expected = item.get(hash_field)
        if not relative or not expected:
            continue
        path = checked_child(root, relative)
        if not path.is_file():
            failures.append(f"missing: {relative}")
            continue
        actual = sha256(path)
        if actual.lower() != expected.lower():
            failures.append(f"hash mismatch: {relative}")
            continue
        checked += 1
    return {"manifest": manifest, "verified_file_hashes": checked, "failures": failures}


def snapshot_uuid(vbox_path: Path, name: str) -> str | None:
    if not vbox_path.is_file():
        return None
    tree = ET.parse(vbox_path)
    ns = {"v": "http://www.virtualbox.org/"}
    for snapshot in tree.findall(".//v:Snapshot", ns):
        if snapshot.get("name") == name:
            return (snapshot.get("uuid") or "").strip("{}")
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument(
        "--vbox",
        type=Path,
        default=Path.home() / "VirtualBox VMs" / "WGCleanENV" / "WGCleanENV.vbox",
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"(rehearsal|linux)-(N0|N1|S0|S1|S2)-\d{2,}", args.run_id):
        parser.error("invalid N0-S2 run ID")
    rehearsal = args.run_id.startswith("rehearsal-")
    study_folder = "lifecycle-rehearsal" if rehearsal else "lifecycle-study"
    run_dir = PROJECT / "results" / study_folder / args.run_id
    output = args.output or run_dir / "verification.json"
    if output.exists():
        parser.error(f"output already exists: {output}")
    capture = json.loads((run_dir / "capture.json").read_text(encoding="utf-8-sig"))
    pcap = checked_child(run_dir, capture["pcap_path"])
    pcap_hash = sha256(pcap)
    capture_ok = (
        capture["status"] == "trace_collected"
        and pcap.stat().st_size == capture["pcap_bytes"]
        and pcap_hash.lower() == capture["pcap_sha256"].lower()
    )
    udp_count = 0
    wg_port_count = 0
    wg_port_packets = []
    wireguard_types: dict[str, int] = {}
    for packet in iter_udp(str(pcap)):
        udp_count += 1
        if 51820 in (packet.source_port, packet.destination_port):
            wg_port_count += 1
            wg_port_packets.append(
                {
                    "source_ip": packet.source,
                    "destination_ip": packet.destination,
                    "source_port": packet.source_port,
                    "destination_port": packet.destination_port,
                    "payload_sha256": hashlib.sha256(packet.udp).hexdigest(),
                    "payload_bytes": len(packet.udp),
                }
            )
        parsed = _wireguard(packet.udp)
        if parsed:
            wireguard_types[parsed[0]] = wireguard_types.get(parsed[0], 0) + 1

    live_root = PROJECT / "vm-data" / f"wg-live-{args.run_id}"
    export_root = PROJECT / "vm-data" / f"wg-pilot-{args.run_id}"
    live = verify_manifest(live_root, "manifest.json", "path", "sha256")
    export = verify_manifest(export_root, "export-manifest.json", "export_path", "export_sha256")
    package_status = export_root / "evidence" / "var" / "lib" / "dpkg" / "status"
    packages = package_status.read_text(encoding="utf-8", errors="replace")
    wg_tools_installed = any(
        re.search(r"(?m)^Package: wireguard-tools$", stanza)
        and re.search(r"(?m)^Status: install ok installed$", stanza)
        for stanza in packages.split("\n\n")
    )
    live_interfaces = (live_root / "wg-interfaces.txt").read_text(
        encoding="utf-8", errors="replace"
    ).strip()
    live_links = (live_root / "wireguard-links.txt").read_text(
        encoding="utf-8", errors="replace"
    ) if (live_root / "wireguard-links.txt").is_file() else ""
    live_wg0 = re.search(r"(?m)^\d+:\s+wg0:", live_links) is not None
    live_public_keys = (live_root / "wg-public-key.txt").read_text(
        encoding="utf-8", errors="replace"
    ) if (live_root / "wg-public-key.txt").is_file() else ""
    exported_wg_configs = [
        item["source"]
        for item in export["manifest"]["files"]
        if item.get("source", "").startswith("/etc/wireguard/")
    ]
    post_uuid = snapshot_uuid(args.vbox, f"{args.run_id}-post")
    stimulus = None
    client_setup = None
    if capture["scenario_id"] == "N1":
        stimulus = json.loads((run_dir / "stimulus.json").read_text(encoding="utf-8-sig"))
    if capture["scenario_id"] in ("S0", "S1", "S2"):
        client_setup = json.loads(
            (run_dir / "client-setup.json").read_text(encoding="utf-8-sig")
        )
    checks = {
        "capture_manifest_hash_and_size": capture_ok,
        "live_file_hashes": not live["failures"],
        "sanitized_export_hashes": not export["failures"],
        "post_snapshot_present": post_uuid is not None,
    }
    if capture["scenario_id"] == "N0":
        checks.update(
            {
                "no_wg_structures_in_pcap": not wireguard_types,
                "no_udp_51820_in_pcap": wg_port_count == 0,
                "no_installed_wireguard_tools": not wg_tools_installed,
                "no_live_wg_interface": not live_wg0,
                "no_exported_wg_config": not exported_wg_configs,
            }
        )
    if capture["scenario_id"] == "N1":
        checks.update(
            {
                "one_unrelated_udp_on_51820": (
                    wg_port_count == 1
                    and wg_port_packets[0]["destination_ip"] == stimulus["destination_ip"]
                    and wg_port_packets[0]["destination_port"] == stimulus["destination_port"]
                    and wg_port_packets[0]["payload_sha256"] == stimulus["payload_sha256"]
                    and stimulus["expected_wireguard"] is False
                ),
                "no_wg_structures_in_pcap": not wireguard_types,
                "no_installed_wireguard_tools": not wg_tools_installed,
                "no_live_wg_interface": not live_wg0,
                "no_exported_wg_config": not exported_wg_configs,
            }
        )
    if capture["scenario_id"] == "S0":
        sanitized_config = export_root / "evidence" / "etc" / "wireguard" / "wg0.conf"
        config_text = (
            sanitized_config.read_text(encoding="utf-8", errors="replace")
            if sanitized_config.is_file()
            else ""
        )
        interface_block = config_text.split("[Peer]", 1)[0]
        client_public_in_export = re.search(
            r"(?m)^PublicKey\s*=\s*([A-Za-z0-9+/]{43}=)\s*$", interface_block
        )
        checks.update(
            {
                "wireguard_tools_installed": wg_tools_installed,
                "wg0_config_exported": "/etc/wireguard/wg0.conf" in exported_wg_configs,
                "config_private_key_redacted": (
                    not re.search(r"(?m)^\s*PrivateKey\s*=", config_text)
                    and client_public_in_export is not None
                    and client_public_in_export.group(1) == client_setup["client_public_key"]
                ),
                "no_live_wg_interface": not live_wg0,
                "no_wg_structures_in_pcap": not wireguard_types,
                "no_udp_51820_in_pcap": wg_port_count == 0,
                "client_setup_inactive": (
                    client_setup["scenario_id"] == "S0"
                    and client_setup["client_wg_interface_present"] is False
                    and client_setup["config_mode"] == "0o600"
                ),
            }
        )
    client_handshake = None
    peer_activation = None
    peer_state = None
    if capture["scenario_id"] in ("S1", "S2"):
        sanitized_config = export_root / "evidence" / "etc" / "wireguard" / "wg0.conf"
        config_text = (
            sanitized_config.read_text(encoding="utf-8", errors="replace")
            if sanitized_config.is_file()
            else ""
        )
        interface_block = config_text.split("[Peer]", 1)[0]
        client_public_in_export = re.search(
            r"(?m)^PublicKey\s*=\s*([A-Za-z0-9+/]{43}=)\s*$", interface_block
        )
        client_handshake = json.loads(
            (run_dir / "client-handshake.json").read_text(encoding="utf-8-sig")
        )
        peer_activation = json.loads(
            (run_dir / "peer-activation.json").read_text(encoding="utf-8-sig")
        )
        peer_state = json.loads((run_dir / "peer-state.json").read_text(encoding="utf-8-sig"))
        client_latest = (live_root / "wg-latest-handshakes.txt").read_text(
            encoding="utf-8", errors="replace"
        )
        checks.update(
            {
                "wireguard_tools_installed": wg_tools_installed,
                "wg0_config_exported": "/etc/wireguard/wg0.conf" in exported_wg_configs,
                "config_private_key_redacted": (
                    not re.search(r"(?m)^\s*PrivateKey\s*=", config_text)
                    and client_public_in_export is not None
                    and client_public_in_export.group(1) == client_setup["client_public_key"]
                ),
                "live_wg0_interface": (
                    live_wg0
                    and client_setup["client_public_key"] in live_public_keys
                ),
                "client_handshake_recorded": (
                    client_handshake["client_public_key"] == client_setup["client_public_key"]
                    and re.search(r"[1-9][0-9]{9}", client_handshake["latest_handshakes"])
                    is not None
                    and re.search(r"[1-9][0-9]{9}", client_latest) is not None
                    and client_handshake["application_workload_started"] is False
                ),
                "peer_handshake_recorded": (
                    peer_activation["client_public_key"] == client_setup["client_public_key"]
                    and peer_activation["peer_public_key"] == client_setup["peer_public_key"]
                    and peer_state["peer_public_key"] == client_setup["peer_public_key"]
                    and re.search(r"[1-9][0-9]{9}", peer_state["latest_handshakes"])
                    is not None
                ),
                "outer_initiation_and_response": (
                    wireguard_types.get("initiation", 0) >= 1
                    and wireguard_types.get("response", 0) >= 1
                    and wg_port_count >= 2
                ),
                "peer_clock_records": (
                    (run_dir / "peer-clock-before.json").is_file()
                    and (run_dir / "peer-clock-after.json").is_file()
                ),
            }
        )
    client_workload = None
    peer_ground_truth = None
    if capture["scenario_id"] == "S2":
        client_workload = json.loads(
            (run_dir / "client-workload.json").read_text(encoding="utf-8-sig")
        )
        ground_root = run_dir / f"wg-peer-{args.run_id}"
        summary = json.loads((ground_root / "summary.json").read_text(encoding="utf-8"))
        ready = json.loads((ground_root / "ready.json").read_text(encoding="utf-8"))
        events = [
            json.loads(line)
            for line in (ground_root / "events.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        ground_failures = []
        manifest_lines = (ground_root / "manifest.sha256").read_text(
            encoding="utf-8"
        ).splitlines()
        manifest_names = set()
        for line in manifest_lines:
            digest, relative = line.split(maxsplit=1)
            name = relative.lstrip("*")
            manifest_names.add(name)
            path = checked_child(ground_root, name)
            if not path.is_file() or sha256(path) != digest:
                ground_failures.append(relative)
        http_events = [event for event in events if event.get("event") == "http_get"]
        dns_events = [event for event in events if event.get("event") == "dns_query"]
        checks.update(
            {
                "peer_ground_truth_hashes": (
                    not ground_failures
                    and manifest_names == {
                        "workload.bin", "ready.json", "events.jsonl", "summary.json",
                        "stdout.log", "worker.pid", "stop",
                    }
                    and len(manifest_lines) == 7
                ),
                "client_http_matches_peer": (
                    client_workload["http_response_bytes"] == 1024
                    and client_workload["http_response_bytes"] == summary["workload_bytes"]
                    and client_workload["http_payload_sha256"] == summary["workload_sha256"]
                    and summary["workload_sha256"] == sha256(ground_root / "workload.bin")
                ),
                "peer_http_event": (
                    summary["counts"]["http_get"] == 1
                    and len(http_events) == 1
                    and http_events[0]["source_ip"] == "10.239.0.1"
                    and http_events[0]["path"] == "/workload.bin"
                    and http_events[0]["response_bytes"] == 1024
                ),
                "peer_dns_event": (
                    summary["counts"]["dns_query"] == 1
                    and len(dns_events) == 1
                    and dns_events[0]["source_ip"] == "10.239.0.1"
                    and dns_events[0]["query"] == "pilot.test"
                    and dns_events[0]["answer"] == "10.239.0.2"
                    and client_workload["dns_answer"] == "10.239.0.2"
                ),
                "wireguard_transport_in_outer_pcap": (
                    wireguard_types.get("transport", 0) >= 1
                ),
                "peer_ready_before_summary": (
                    ready["bind_ip"] == "10.239.0.2"
                    and summary["bind_ip"] == "10.239.0.2"
                    and ready["workload_sha256"] == summary["workload_sha256"]
                ),
            }
        )
        peer_ground_truth = {
            "path": str(ground_root),
            "summary": summary,
            "events": events,
            "hash_failures": ground_failures,
        }
    result = {
        "run_id": args.run_id,
        "scenario_id": capture["scenario_id"],
        "rehearsal_only": rehearsal,
        "checks": checks,
        "all_checks_passed": all(checks.values()),
        "pcap": {
            "path": str(pcap),
            "bytes": pcap.stat().st_size,
            "sha256": pcap_hash,
            "udp_packets": udp_count,
            "udp_packets_on_51820": wg_port_count,
            "packets_on_51820": wg_port_packets,
            "wireguard_structures": wireguard_types,
        },
        "live": {
            "path": str(live_root),
            "verified_file_hashes": live["verified_file_hashes"],
            "failures": live["failures"],
            "wireguard_interfaces_text": live_interfaces,
            "wireguard_link_has_wg0": live_wg0,
        },
        "sanitized_export": {
            "path": str(export_root),
            "verified_file_hashes": export["verified_file_hashes"],
            "failures": export["failures"],
            "wireguard_tools_installed": wg_tools_installed,
            "wireguard_config_sources": exported_wg_configs,
            "journal_record_count": next(
                (
                    item.get("record_count")
                    for item in export["manifest"]["files"]
                    if item.get("source") == "journalctl"
                ),
                None,
            ),
        },
        "post_snapshot_uuid": post_uuid,
        "stimulus": stimulus,
        "client_setup": client_setup,
        "client_handshake": client_handshake,
        "peer_activation": peer_activation,
        "peer_state": peer_state,
        "client_workload": client_workload,
        "peer_ground_truth": peer_ground_truth,
        "limitations": [
            "Evidence verification checks integrity and scenario consistency; it does not calculate research accuracy or persistence rates.",
            "The sanitized export is not a post-mortem disk image.",
            "A negative PCAP result applies only to this captured interval.",
        ],
    }
    with output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(f"Verification: {output}")
    print(f"Checks: {sum(checks.values())}/{len(checks)} passed")
    return 0 if result["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
