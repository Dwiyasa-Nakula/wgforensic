#!/usr/bin/env python3
"""Verify one S3-S5b formal run's paired views and post snapshot."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

from verify_linux_rehearsal import PROJECT, checked_child, sha256, snapshot_uuid, verify_manifest

import sys
sys.path.insert(0, str(PROJECT / "wgforensic"))
from wgforensic.pcap import _wireguard, iter_udp  # noqa: E402

VBOX = Path.home() / "VirtualBox VMs" / "WGCleanENV" / "WGCleanENV.vbox"
PINNED_PACKAGE = "1.0.20210914-1ubuntu4"


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def package_version(root: Path) -> str | None:
    status = (root / "evidence/var/lib/dpkg/status").read_text(encoding="utf-8", errors="replace")
    for stanza in re.split(r"\r?\n\r?\n", status):
        if re.search(r"(?m)^Package: wireguard-tools$", stanza):
            installed = re.search(r"(?m)^Status: install ok installed$", stanza)
            version = re.search(r"(?m)^Version: (\S+)$", stanza)
            return version.group(1) if installed and version else None
    return None


def wg_link(root: Path) -> bool:
    path = root / "wireguard-links.txt"
    return bool(path.is_file() and re.search(r"(?m)^\d+:\s+wg0:", path.read_text(errors="replace")))


def config(root: Path, manifest: dict) -> tuple[bool, bool]:
    present = any(item.get("source") == "/etc/wireguard/wg0.conf" for item in manifest["files"])
    path = root / "evidence/etc/wireguard/wg0.conf"
    content = path.read_text(errors="replace") if path.is_file() else ""
    redacted = present and bool(content) and not re.search(r"(?m)^\s*PrivateKey\s*=", content)
    return present, redacted


def capture_check(run_dir: Path, name: str) -> dict:
    record = read_json(run_dir / name)
    path = checked_child(run_dir, record["pcap_path"])
    valid = (record["status"] == "trace_collected"
             and path.is_file()
             and path.stat().st_size == record["pcap_bytes"]
             and sha256(path) == record["pcap_sha256"])
    types: dict[str, int] = {}
    outer_packets = 0
    for packet in iter_udp(str(path)):
        if 51820 in (packet.source_port, packet.destination_port):
            outer_packets += 1
        parsed = _wireguard(packet.udp)
        if parsed:
            types[parsed[0]] = types.get(parsed[0], 0) + 1
    return {"record": record, "valid": valid, "wireguard_types": types,
            "udp_51820_packets": outer_packets}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--vbox", type=Path, default=VBOX)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    match = re.fullmatch(r"linux-(S3|S4a|S4b|S5a|S5b)-(0[1-4])", args.run_id)
    if not match or (match.group(2) == "04" and match.group(1) != "S4b"):
        parser.error("expected a registered S3-S5b formal run ID")
    scenario = match.group(1)
    run_dir = PROJECT / "results/lifecycle-study" / args.run_id
    output = args.output or run_dir / "verification.json"
    if output.exists():
        parser.error(f"verification output already exists: {output}")
    main_capture = capture_check(run_dir, "capture.json")
    second_capture = capture_check(run_dir, "capture-after-restart.json") if scenario == "S4b" else None
    pre_live_root = PROJECT / "vm-data" / f"wg-live-{args.run_id}-pre"
    post_live_root = PROJECT / "vm-data" / f"wg-live-{args.run_id}-post"
    pre_export_root = PROJECT / "vm-data" / f"wg-pilot-{args.run_id}-pre"
    post_export_root = PROJECT / "vm-data" / f"wg-pilot-{args.run_id}-post"
    pre_live = verify_manifest(pre_live_root, "manifest.json", "path", "sha256")
    post_live = verify_manifest(post_live_root, "manifest.json", "path", "sha256")
    pre_export = verify_manifest(pre_export_root, "export-manifest.json", "export_path", "export_sha256")
    post_export = verify_manifest(post_export_root, "export-manifest.json", "export_path", "export_sha256")
    pre_config, pre_redacted = config(pre_export_root, pre_export["manifest"])
    post_config, post_redacted = config(post_export_root, post_export["manifest"])
    action = read_json(run_dir / "lifecycle-action.json")
    client_setup = read_json(run_dir / "client-setup.json")
    client_handshake = read_json(run_dir / "client-handshake.json")
    client_workload = read_json(run_dir / "client-workload.json")
    peer_activation = read_json(run_dir / "peer-activation.json")
    peer_state = read_json(run_dir / "peer-state.json")
    peer_root = run_dir / f"wg-peer-{args.run_id}"
    peer_summary = read_json(peer_root / "summary.json")
    peer_events = [json.loads(line) for line in (peer_root / "events.jsonl").read_text().splitlines() if line.strip()]
    peer_hash_failures = []
    for line in (peer_root / "manifest.sha256").read_text().splitlines():
        digest, relative = line.split(maxsplit=1)
        path = checked_child(peer_root, relative.lstrip("*"))
        if not path.is_relative_to(peer_root.resolve()) or not path.is_file() or sha256(path) != digest:
            peer_hash_failures.append(relative)
    post_uuid = snapshot_uuid(args.vbox, f"{args.run_id}-post")
    pre_wg = wg_link(pre_live_root)
    post_wg = wg_link(post_live_root)
    pre_package = package_version(pre_export_root)
    post_package = package_version(post_export_root)
    expected_post_config = scenario != "S5a"
    expected_post_package = scenario != "S5b"
    http_events = [item for item in peer_events if item.get("event") == "http_get"]
    dns_events = [item for item in peer_events if item.get("event") == "dns_query"]
    action_ok = action.get("scenario_id") == scenario and action.get("success") is True
    if scenario in ("S3", "S5a", "S5b"):
        action_ok = action_ok and (
            action["before"]["wg0_link_present"] is True
            and action["after"]["wg0_link_present"] is False
            and action["before"]["boot_id"] == action["after"]["boot_id"]
        )
    else:
        action_ok = action_ok and (
            action["before_boot_id"] != action["after_boot_id"]
            and action["method"] == ("sudo systemctl reboot" if scenario == "S4a"
                                      else "VBoxManage controlvm poweroff; startvm")
        )
    checks = {
        "main_capture_hash_and_size": main_capture["valid"],
        "main_capture_identity": (
            main_capture["record"].get("run_id") == args.run_id
            and main_capture["record"].get("scenario_id") == scenario
            and main_capture["record"].get("segment") == "Main"
            and main_capture["record"].get("pcap_path") == (
                "outer-before-restart.pcap" if scenario == "S4b" else "outer.pcap"
            )
        ),
        "main_capture_handshake_and_transport": (
            main_capture["wireguard_types"].get("initiation", 0) >= 1
            and main_capture["wireguard_types"].get("response", 0) >= 1
            and main_capture["wireguard_types"].get("transport", 0) >= 1
        ),
        "restart_capture_if_required": (second_capture is not None and second_capture["valid"])
            if scenario == "S4b" else second_capture is None,
        "restart_capture_identity": (
            second_capture is not None
            and second_capture["record"].get("run_id") == args.run_id
            and second_capture["record"].get("scenario_id") == scenario
            and second_capture["record"].get("segment") == "AfterRestart"
            and second_capture["record"].get("pcap_path") == "outer-after-restart.pcap"
        ) if scenario == "S4b" else second_capture is None,
        "pre_live_hashes": not pre_live["failures"] and pre_live["verified_file_hashes"] >= 20,
        "post_live_hashes": not post_live["failures"] and post_live["verified_file_hashes"] >= 20,
        "pre_export_hashes": not pre_export["failures"] and pre_export["verified_file_hashes"] >= 6,
        "post_export_hashes": not post_export["failures"] and post_export["verified_file_hashes"] >= 6,
        "paired_bundle_identity": (
            pre_live["manifest"].get("acquisition_type") == post_live["manifest"].get("acquisition_type") == "linux_live"
            and pre_live["manifest"].get("memory_status") == post_live["manifest"].get("memory_status") == "not_requested"
            and pre_export["manifest"].get("output") == f"/tmp/wg-pilot-{args.run_id}-pre"
            and post_export["manifest"].get("output") == f"/tmp/wg-pilot-{args.run_id}-post"
        ),
        "pre_active_post_inactive": pre_wg and not post_wg,
        "pre_package_pinned": pre_package == PINNED_PACKAGE,
        "post_package_expected": (post_package == PINNED_PACKAGE) if expected_post_package else post_package is None,
        "pre_config_redacted": pre_config and pre_redacted,
        "post_config_expected": (post_config and post_redacted) if expected_post_config else not post_config,
        "client_peer_identity": (
            client_setup["client_public_key"] == client_handshake["client_public_key"]
            == peer_activation["client_public_key"]
            and client_setup["peer_public_key"] == peer_state["peer_public_key"]
            and re.search(r"[1-9][0-9]{9}", client_handshake["latest_handshakes"]) is not None
            and re.search(r"[1-9][0-9]{9}", peer_state["latest_handshakes"]) is not None
        ),
        "peer_ground_truth_hashes": not peer_hash_failures and len(
            (peer_root / "manifest.sha256").read_text().splitlines()
        ) >= 6,
        "http_dns_workload_matches_peer": (
            client_workload["http_response_bytes"] == peer_summary["workload_bytes"] == 1024
            and client_workload["http_payload_sha256"] == peer_summary["workload_sha256"]
            == sha256(peer_root / "workload.bin")
            and client_workload["dns_answer"] == "10.239.0.2"
            and peer_summary["counts"] == {"http_get": 1, "dns_query": 1}
            and len(http_events) == 1 and len(dns_events) == 1
            and http_events[0]["source_ip"] == dns_events[0]["source_ip"] == "10.239.0.1"
        ),
        "declared_action_and_boot": action_ok,
        "post_snapshot_present": post_uuid is not None,
        "client_peer_clock_records": all((run_dir / name).is_file() for name in (
            "clock-before.json", "clock-after.json", "peer-clock-before.json", "peer-clock-after.json"
        )),
    }
    if scenario == "S5b":
        log = run_dir / "apt-purge.log"
        purge = action["actions"][-1]
        checks["purge_log_hash"] = (log.is_file() and sha256(log) == purge.get("log_sha256")
                                    and log.stat().st_size == purge.get("log_bytes"))
    result = {
        "run_id": args.run_id, "scenario_id": scenario, "rehearsal_only": False,
        "checks": checks, "all_checks_passed": all(checks.values()),
        "post_snapshot_uuid": post_uuid,
        "main_capture": main_capture,
        "after_restart_capture": second_capture,
        "pre_live": {"path": str(pre_live_root), "verified_file_hashes": pre_live["verified_file_hashes"], "wg0": pre_wg},
        "post_live": {"path": str(post_live_root), "verified_file_hashes": post_live["verified_file_hashes"], "wg0": post_wg},
        "pre_export": {"path": str(pre_export_root), "verified_file_hashes": pre_export["verified_file_hashes"], "package_version": pre_package, "config_present": pre_config},
        "post_export": {"path": str(post_export_root), "verified_file_hashes": post_export["verified_file_hashes"], "package_version": post_package, "config_present": post_config},
        "peer_ground_truth_hash_failures": peer_hash_failures,
        "action": action,
        "limitations": ["Paired live and sanitized exports do not imply matched pre/post disk images.",
                        "No persistence or accuracy rate is calculated by this integrity verifier."],
    }
    with output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(f"Verification: {output}")
    print(f"Checks: {sum(checks.values())}/{len(checks)} passed")
    return 0 if result["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
