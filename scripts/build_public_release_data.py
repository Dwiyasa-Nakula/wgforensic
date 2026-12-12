"""Build small, redacted aggregate result files from local validation JSON."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "public-data"


def load(relative: str) -> dict:
    return json.loads((ROOT / relative).read_text(encoding="utf-8-sig"))


def record_digest(relative: str) -> str:
    return hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()


def metric_rows(data: dict) -> list[dict]:
    fields = ("claim", "mode", "view", "units", "TP", "FP", "FN", "TN",
              "precision", "recall", "false_positive_rate")
    return [{key: metric.get(key) for key in fields} for metric in data["metrics"]]


def direction_totals(session: dict) -> dict:
    directions = session["directions"]
    frames = [frame for direction in directions for frame in direction.get("authenticated_frames", [])]
    if len(frames) != len(set(frames)):
        raise ValueError("WireGuard result repeats authenticated frame locators")
    captured = sum(int(direction["captured_packets"]) for direction in directions)
    if len(frames) > captured:
        raise ValueError("WireGuard authenticated-frame count exceeds captured packet count")
    return {
        "captured_packets": captured,
        "authenticated_packets": len(frames),
        "keepalives": sum(int(direction.get("keepalives", 0)) for direction in directions),
    }


def build() -> None:
    v1_path = "results/formal-scoring-v1/evaluator/metrics.json"
    v2_path = "results/formal-scoring-v2/metrics.json"
    disk_path = "results/formal-disk-analysis-v1/score.json"
    wg_path = "results/windows-wireguard-memory-20261126-011914/windows-transport-validation.json"
    ovpn_path = "results/windows-openvpn-pilot-01-memory/capture02/transport-validation.json"
    rp_path = "results/rosenpass-20261103-234948/pilot-verification.json"

    v1 = load(v1_path)
    v2 = load(v2_path)
    disk = load(disk_path)
    wg = load(wg_path)
    ovpn = load(ovpn_path)
    rosenpass = load(rp_path)

    if len(wg.get("results", [])) < 2:
        raise ValueError("WireGuard validation must include positive and bounded-negative sessions")
    wg_totals = [(session, direction_totals(session)) for session in wg["results"]]
    positive = max((item for item in wg_totals if item[1]["authenticated_packets"] > 0),
                   key=lambda item: item[1]["authenticated_packets"], default=None)
    negative = max((item for item in wg_totals if item[1]["captured_packets"] > 0
                    and item[1]["authenticated_packets"] == 0),
                   key=lambda item: item[1]["captured_packets"], default=None)
    if positive is None or negative is None:
        raise ValueError("WireGuard validation is missing a positive or bounded-negative session")
    positive_session, positive_totals = positive
    negative_session, negative_totals = negative

    ovpn_results = ovpn.get("results", [])
    if not ovpn_results:
        raise ValueError("OpenVPN validation has no result record")
    ovpn_result = ovpn_results[0]
    ovpn_auth = ovpn_result.get("authenticated_frames", [])
    if len(ovpn_auth) != len(set(ovpn_auth)) or len(ovpn_auth) > int(ovpn_result["outer_data_packets"]):
        raise ValueError("OpenVPN authenticated-frame totals are inconsistent")

    OUT.mkdir(parents=True, exist_ok=True)
    records = {
        "linux-network-metrics.json": {
            "title": "Linux WireGuard network scoring aggregates",
            "valid_run_count": 30,
            "v1": {
                "source_record_sha256": record_digest(v1_path),
                "scored_units": v1.get("scored_units"),
                "metrics": metric_rows(v1),
                "note": "Original network scoring release; retained alongside the amended v2 results for transparency.",
            },
            "v2": {
                "source_record_sha256": record_digest(v2_path),
                "network_claim_units": v2.get("network_claim_units"),
                "packet_utc_timeline_scored": v2.get("packet_utc_timeline_scored"),
                "metrics": metric_rows(v2),
                "note": "Amended main-view network scoring. Post-view PCAP claims are reported separately because their truth population is negative-only.",
            },
            "limits": [
                "Metrics summarize one controlled 30-run lab and are not a universal VPN detection rate.",
                "Invalid attempts are excluded from the formal denominator.",
                "The evaluator ground-truth manifests and peer witness files are not included.",
            ],
        },
        "linux-disk-metrics.json": {
            "title": "Linux post-run disk lifecycle scoring aggregates",
            "population": disk.get("population"),
            "unit": disk.get("unit"),
            "metrics": disk.get("metrics"),
            "scenario_summary": disk.get("scenario_summary"),
            "selected_path_concordance": disk.get("selected_path_concordance"),
            "source_record_sha256": record_digest(disk_path),
            "limits": disk.get("limits"),
            "per-run rows, snapshot UUIDs, and truth manifests": "withheld from this public aggregate",
        },
        "windows-vpn-pilot-summary.json": {
            "title": "Windows WireGuard and OpenVPN memory validation aggregates",
            "wireguard": {
                "positive_session": {
                    **positive_totals,
                    "matched_echo_request_reply_pairs": int(positive_session.get("matched_echo_request_reply_pairs", 0)),
                },
                "bounded_negative_session": negative_totals,
                "validation_scope": wg.get("scope"),
                "source_record_sha256": record_digest(wg_path),
            },
            "openvpn": {
                "captured_data_frames": int(ovpn_result["outer_data_packets"]),
                "authenticated_frames": len(ovpn_auth),
                "byte_matching_inner_frames": len(ovpn_result.get("byte_matching_inner_frames", [])),
                "unique_candidate_keys_tested": ovpn.get("unique_schedule_keys"),
                "validation_scope": ovpn.get("scope"),
                "source_record_sha256": record_digest(ovpn_path),
            },
            "limits": [
                "One controlled pilot per product; the counts are not recovery rates.",
                "The WireGuard negative result is bounded to the recorded search and selected session.",
                "Only aggregate counts are published; RAM cores, packet captures, keys, and plaintext are excluded.",
            ],
        },
        "rosenpass-pilot-summary.json": {
            "title": "Rosenpass-assisted WireGuard development pilot summary",
            "file_checks": len(rosenpass.get("file_checks", [])),
            "recorded_checks_passed": sum(value is True for value in rosenpass.get("checks", {}).values()),
            "recorded_check_count": len(rosenpass.get("checks", {})),
            "psk_epochs": rosenpass.get("psk_epochs"),
            "observed_rotation_seconds": rosenpass.get("observed_rotation_seconds"),
            "wireguard_packet_counts": rosenpass.get("wg_counts"),
            "rosenpass_port_packet_count": rosenpass.get("rosenpass_port_packets"),
            "source_record_sha256": record_digest(rp_path),
            "limits": [
                "One development pilot, not a repeated accuracy study.",
                "PSK equality/installation is based on instrumented endpoint checks; secret values are omitted and cannot be independently recomputed from this summary.",
                "UDP port classification does not by itself authenticate Rosenpass messages.",
            ],
        },
    }

    for name, data in records.items():
        target = OUT / name
        target.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Wrote {target.relative_to(ROOT)} ({target.stat().st_size} bytes)")


if __name__ == "__main__":
    build()
