"""Render the complete forensic artifact guide and findings as an A4 PDF.

Presents the 2,439-row artifact corpus in the investigative style of
wgforensic's case reports: explaining what each file is, what data sits inside
it, why it is an artifact, why an investigator uses it, and where its limits
lie, without exporting private keys, PSKs, or plaintext packet bytes.
"""

from __future__ import annotations

import collections
import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "wgforensic"))
from wgforensic.pdf_layout import (  # noqa: E402
    BLUE, LEFT, MUTED, NAVY, PAGE_W, PALE, RIGHT, RULE, WIDTH, _Pages, _width,
)

REPORT_DIR = ROOT / "results/complete-artifact-report-20261112"
OUT = REPORT_DIR / "C-report.pdf"


def load_json(relative: str) -> dict | list:
    return json.loads((ROOT / relative).read_text(encoding="utf-8-sig"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class ArtifactGuidePages(_Pages):
    """Extends _Pages with subheadings and header-fit validation."""

    def subsection(self, title: str) -> None:
        self.ensure(140)
        self.y += 5
        self.text(LEFT, self.y, title, 10.2, bold=True, color=NAVY)
        self.y += 15
        self.line(LEFT, self.y, PAGE_W - RIGHT, self.y, RULE)
        self.y += 7

    def checked_table(
        self,
        headers: list[str],
        rows: list[list[str]],
        widths: list[float],
        font_size: float = 7.3,
    ) -> None:
        for label, width in zip(headers, widths):
            if _width(label, 8.0, bold=True) > width - 10:
                raise ValueError(f"Header '{label}' too wide for column ({width}pt)")
        self.table(headers, rows, widths, font_size=font_size)


def main() -> None:
    summary = load_json("results/complete-artifact-report-20261112/inventory-summary.json")
    overview = load_json("results/complete-artifact-report-20261112/content-overview.json")
    with (REPORT_DIR / "artifact-content-index.csv").open(newline="", encoding="utf-8") as fh:
        index_rows = list(csv.DictReader(fh))
    with (ROOT / "results/run-register.csv").open(newline="", encoding="utf-8-sig") as fh:
        register = list(csv.DictReader(fh))

    v1_metrics = load_json("results/formal-scoring-v1/evaluator/metrics.json")
    v2_metrics = load_json("results/formal-scoring-v2/metrics.json")
    lifecycle_sum = load_json("results/formal-scoring-v1/evaluator/lifecycle-summary.json")
    pcap_audit = load_json("results/formal-independent-pcap-audit/audit.json")
    disk_score = load_json("results/formal-disk-analysis-v1/score.json")
    disk_obs = load_json("results/formal-disk-analysis-v1/observations.json")
    ext4_val = load_json("results/formal-disk-analysis-v1/ext4-reader-validation.json")
    mem_scan = load_json("results/memory-analysis-20261030-223841/scan.json")
    mem_attempt = load_json("results/memory-analysis-20261030-223841/decryption-attempt.json")
    mem_val = load_json("results/memory-analysis-20261030-223841/decrypted-validation.json")
    vmcore_manifest = load_json("vm-data/vmcore-20261030-223841/manifest.json")
    oct_gt = load_json("vm-data/wg-netlab-20261030-223825/ground-truth.json")
    oct_vdi_manifest = load_json("vm-data/disk-images/ubuntu-offline-20261030-155319.manifest.json")
    oct_offline_ver = load_json("results/ubuntu-offline-disk-20261030-155319/verification.json")
    rosen_ver = load_json("results/rosenpass-20261103-234948/pilot-verification.json")
    rosen_gt = load_json("vm-data/wg-rosenpass-20261103-234948/ground-truth.json")
    rosen_prov = load_json("vm-data/wg-rosenpass-20261103-234948/tool-provenance.json")
    win_preflight = load_json("results/windows-multi-vpn-preflight-20261112.json")
    wg_windows_validation = load_json(
        "results/windows-wireguard-memory-20261126-011914/windows-transport-validation.json"
    )
    openvpn_memory_validation = load_json(
        "results/windows-openvpn-pilot-01-memory/capture02/transport-validation.json"
    )

    def direction_totals(session: dict) -> tuple[int, int, int]:
        directions = session.get("directions")
        if not isinstance(directions, list):
            raise ValueError("Windows WireGuard validation has no directions list")
        captured = sum(int(direction["captured_packets"]) for direction in directions)
        authenticated_frames = [
            frame for direction in directions for frame in direction.get("authenticated_frames", [])
        ]
        if len(authenticated_frames) != len(set(authenticated_frames)):
            raise ValueError("Windows WireGuard validation repeats authenticated frame numbers")
        if len(authenticated_frames) > captured:
            raise ValueError("Windows WireGuard validation authenticates more frames than were captured")
        return captured, len(authenticated_frames), sum(int(d.get("keepalives", 0)) for d in directions)

    wg_sessions = wg_windows_validation.get("results")
    if not isinstance(wg_sessions, list) or not wg_sessions:
        raise ValueError("Windows WireGuard validation has no session results")
    wg_positive = max((s for s in wg_sessions if direction_totals(s)[1]),
                      key=lambda s: direction_totals(s)[1], default=None)
    wg_negative = max((s for s in wg_sessions if direction_totals(s)[0] and not direction_totals(s)[1]),
                      key=lambda s: direction_totals(s)[0], default=None)
    if wg_positive is None or wg_negative is None:
        raise ValueError("Windows WireGuard validation lacks positive and bounded-negative session records")
    wg_positive_captured, wg_positive_authenticated, wg_keepalives = direction_totals(wg_positive)
    wg_negative_captured, wg_negative_authenticated, _ = direction_totals(wg_negative)
    wg_echo_pairs = int(wg_positive.get("matched_echo_request_reply_pairs", 0))

    ovpn_sessions = openvpn_memory_validation.get("results")
    if not isinstance(ovpn_sessions, list) or not ovpn_sessions:
        raise ValueError("OpenVPN transport validation has no result records")
    ovpn_session = ovpn_sessions[0]
    ovpn_outer_packets = int(ovpn_session["outer_data_packets"])
    ovpn_authenticated_frames = ovpn_session.get("authenticated_frames")
    if not isinstance(ovpn_authenticated_frames, list):
        raise ValueError("OpenVPN transport validation has no authenticated_frames list")
    if len(ovpn_authenticated_frames) != len(set(ovpn_authenticated_frames)):
        raise ValueError("OpenVPN transport validation repeats authenticated frame numbers")
    if len(ovpn_authenticated_frames) > ovpn_outer_packets:
        raise ValueError("OpenVPN transport validation authenticates more frames than captured")
    ovpn_inner_matches = len(ovpn_session.get("byte_matching_inner_frames", []))
    ovpn_authenticated = len(ovpn_authenticated_frames)

    valid_runs = [r for r in register if r["status"] == "collected"]
    invalid_runs = [r for r in register if r["status"] != "collected"]
    if len(valid_runs) != 30 or len(invalid_runs) != 4:
        raise ValueError("Unexpected run-register counts")

    # Derive exact cohort counts directly from indexed rows and JSON records.
    tshark_totals: collections.Counter[str] = collections.Counter()
    for row in pcap_audit["rows"]:
        tshark_totals.update(row["independent_tshark"]["tshark_counts"])

    live_rows = [r for r in index_rows if r["view"] == "live"]
    live_by_art = collections.defaultdict(list)
    for r in live_rows:
        live_by_art[r["artifact"]].append(r)
    journal_3 = sum("3 relevant journal line(s)" in r["observed_content"] for r in live_by_art["journal-wireguard.txt"])
    journal_1 = sum("1 relevant journal line(s)" in r["observed_content"] for r in live_by_art["journal-wireguard.txt"])
    udp_active = sum("10 socket row(s)" in r["observed_content"] for r in live_by_art["udp-sockets.txt"])
    udp_51820 = sum("51820 text present=True" in r["observed_content"] for r in live_by_art["udp-sockets.txt"])
    wg_err_all = [r for r in live_rows if r["artifact"].startswith("wg-") and r["artifact"].endswith(".error.txt")]
    wg_err_notfound = sum("wg not found" in r["observed_content"] for r in wg_err_all)

    exp_rows = [r for r in index_rows if r["view"] == "live-export"]
    exp_by_art = collections.defaultdict(list)
    for r in exp_rows:
        exp_by_art[r["artifact"]].append(r)
    cfg_sub = sum("public-key substitute" in r["observed_content"] for r in exp_by_art["/etc/wireguard/wg0.conf"])
    cfg_rem = sum("private key removed" in r["observed_content"] for r in exp_by_art["/etc/wireguard/wg0.conf"])
    dpkg_inst = sum("installed=True" in r["observed_content"] for r in exp_by_art["/var/lib/dpkg/status"])
    dpkg_abs = sum("installed=False" in r["observed_content"] for r in exp_by_art["/var/lib/dpkg/status"])

    subsec_qual = sum(
        bool(load_json(f"results/lifecycle-study/{r['run_id']}/run-manifest.json").get("subsecond_timing_qualified"))
        for r in valid_runs
    )

    v1_by_claim = {(m["claim"], m["mode"], m["view"]): m for m in v1_metrics["metrics"]}
    v2_by_claim = {(m["claim"], m["mode"], m["view"]): m for m in v2_metrics["metrics"]}
    pkg_m = v1_by_claim[("package_installed", "combined", "main")]
    cfg_m = v1_by_claim[("config_present", "combined", "main")]
    ini_m = v2_by_claim[("handshake_initiation", "combined", "main")]
    rsp_m = v2_by_claim[("handshake_response", "combined", "main")]
    trn_m = v2_by_claim[("tunnel_transport", "combined", "main")]

    content_idx_path = REPORT_DIR / "artifact-content-index.csv"
    paths_idx_path = REPORT_DIR / "artifact-paths.csv"

    doc = ArtifactGuidePages("VPN-ARTIFACTS-20261213")

    # ------------------------------------------------------------------ Header
    doc.y = 61
    doc.text(LEFT, doc.y, "WireGuard forensic case", 19, bold=True)
    doc.y += 30
    doc.paragraph(
        "complete-artifact-findings-20261213  |  Linux matrix + Windows VPN pilots  |  "
        "Examiner: Forensic Analyst  |  Updated: 2026-12-13",
        size=9, color=MUTED, space_after=11,
    )

    cards = [
        ("INDEXED ARTIFACTS", summary["indexed_artifact_rows"]),
        ("VALID FORMAL RUNS", summary["valid_formal_runs"]),
        ("FORMAL LIVE FILES", summary["views"]["live"]),
        ("EXCLUDED ATTEMPTS", summary["invalid_runs_excluded"]),
    ]
    card_width = (WIDTH - 18) / 4
    for idx, (label, number) in enumerate(cards):
        x = LEFT + idx * (card_width + 6)
        doc.rect(x, doc.y, card_width, 53, PALE)
        doc.text(x + 9, doc.y + 7, str(number), 19, bold=True, color=BLUE)
        doc.text(x + 9, doc.y + 35, label, 7.3, bold=True, color=MUTED)
    doc.y += 68

    doc.paragraph(
        "This PDF explains what each preserved evidence file is, what data resides inside it, "
        "why it constitutes a forensic artifact, and why an investigator uses it alongside its "
        "interpretation limits. It covers 30 valid formal Linux runs (10 scenarios x 3 repeats), "
        "four excluded invalid runs, October WireGuard live/memory/disk pilots, a November "
        "Rosenpass pilot, and later Windows WireGuard, OpenVPN, and Tailscale pilots."
    )
    doc.paragraph(
        "All 2,439 indexed rows are cataloged in artifact-content-index.csv and artifact-paths.csv "
        "without publishing private keys, preshared keys, or plaintext packet bytes. Evaluator-only "
        "ground truth and peer-witness logs remain outside frozen analyzer inputs.",
        color=BLUE,
    )

    # Acquisition map: place this before the report's first evidence table.
    doc.subsection("Evidence files by acquisition method and formal test")
    doc.paragraph(
        "Run IDs below come from the collected rows in run-register.csv. Each ID maps to "
        "results/lifecycle-study/<run-id>/ and its matching vm-data bundle. Invalid attempts "
        "are excluded from these lists.",
        size=8.2,
    )
    scenario_order = ["N0", "N1", "S0", "S1", "S2", "S3", "S4a", "S4b", "S5a", "S5b"]
    grouped_runs = {
        scenario: sorted(r["run_id"] for r in valid_runs if r["scenario_id"] == scenario)
        for scenario in scenario_order
    }
    doc.subsection("LIVE method")
    doc.checked_table(
        ["LIVE FILE(S)", "WHAT THE FILE CONTAINS"],
        [
            ["acquisition-start-utc.txt; acquisition-end-utc.txt; clock-utc.txt",
             "Guest collection start/end and guest wall-clock time."],
            ["uname.txt; network-namespaces.txt",
             "Kernel identity and listed network namespaces."],
            ["wg-interfaces.txt; wireguard-links.txt",
             "WireGuard interface names and detailed Linux link state."],
            ["wg-public-key.txt; wg-endpoints.txt",
             "Interface public identity and current peer underlay endpoint."],
            ["wg-latest-handshakes.txt; wg-transfer.txt",
             "Per-peer handshake epoch and cumulative received/sent byte counters."],
            ["interface-addresses.json; routes.json",
             "Local IPv4 addresses and routing entries, including tunnel routes."],
            ["udp-sockets.txt; journal-wireguard.txt",
             "Socket listing and filtered WireGuard-related journal lines."],
            ["wg-*.error.txt; ip*-error.txt; ss-error.txt; journal-error.txt",
             "Standard error for unavailable/failed commands; empty files mean no stderr captured."],
            ["manifest.json",
             "Names, byte sizes and SHA-256 hashes for the live bundle."],
            ["wg-pilot export: wg0.conf; dpkg/status; dpkg.log; apt/history.log",
             "Redacted tunnel/peer settings; package state; package install/purge history."],
            ["wg-pilot export: journal/syslog; timezone; zoneinfo; export-manifest.json",
             "Selected log context; time-zone rules; source/export paths, hashes and transformations."],
            ["Run folder: outer PCAP; clock JSON; action/client/peer JSON; run-notes.md; verification.json",
             "Captured outer packets; clock samples; controlled steps and observations; operator notes; acceptance checks."],
        ],
        [205, 302],
        font_size=7.3,
    )
    doc.subsection("LIVE files collected for each test")
    live_test_rows = []
    for scenario in scenario_order:
        ids = ", ".join(grouped_runs[scenario])
        bundle_note = (
            "paired -pre/-post checkpoints" if scenario in {"S3", "S4a", "S4b", "S5a", "S5b"}
            else "single live checkpoint"
        )
        live_test_rows.append([scenario, ids, bundle_note])
    doc.checked_table(["TEST", "VALID RUN IDs", "LIVE COLLECTION"], live_test_rows,
                      [55, 250, 202], font_size=7.2)
    doc.subsection("POST method")
    doc.checked_table(
        ["POST FILE / GUEST PATH", "WHAT THE FILE CONTAINS"],
        [
            ["disk-chain.json; post-snapshot.txt",
             "Snapshot UUID, four VDI layer records, and snapshot command output."],
            ["/etc/wireguard/wg0.conf",
             "Current allocated interface/peer configuration file, if present."],
            ["/var/lib/dpkg/status",
             "Current allocated package database and wireguard-tools installation stanza."],
            ["/var/log/dpkg.log; /var/log/apt/history.log",
             "Historical package transitions and APT commands, including install/purge."],
            ["/etc/timezone",
             "Timezone name used to interpret local timestamps."],
            ["observations.json",
             "For targeted runs: path presence, byte count, SHA-256 and comparison with live export."],
        ],
        [205, 302],
        font_size=7.3,
    )
    doc.subsection("POST snapshots collected for each test")
    post_test_rows = []
    for scenario in scenario_order:
        ids = ", ".join(grouped_runs[scenario])
        targeted = (
            "plus five ext4 file-content checks"
            if scenario in {"S3", "S4a", "S4b", "S5a", "S5b"}
            else "snapshot chain recorded; no targeted ext4 content comparison"
        )
        post_test_rows.append([scenario, ids, targeted])
    doc.checked_table(["TEST", "VALID RUN IDs", "POST-MORTEM FILES"], post_test_rows,
                      [55, 250, 202], font_size=7.2)
    doc.subsection("MEMORY method")
    doc.checked_table(
        ["MEMORY FILE / TEST", "WHAT THE FILE CONTAINS"],
        [
            ["Formal N0/N1/S0/S1/S2/S3/S4a/S4b/S5a/S5b",
             "No memory image was acquired for any formal matrix test."],
            ["October development pilot: ubuntu-vmcore.elf",
             "4.32 GB VirtualBox ELF guest-RAM image acquired during the first plain-WireGuard session."],
            ["manifest.json; scan.json",
             "Core acquisition size/hash; static-key candidate offsets and validation results."],
            ["decryption-attempt.json",
             "Candidate receiving-key locations and authenticated packet counts; no raw key bytes."],
            ["decrypted-validation.json",
             "Validated inner packet types/checksums and workload/DNS results; no plaintext packet dump."],
            ["November Rosenpass pilot",
             "No memory image was collected."],
        ],
        [205, 302],
        font_size=7.3,
    )

    # ------------------------------------------ Section 1: File families overview
    doc.section("1  What the evidence files mean")
    doc.checked_table(
        ["FILE FAMILY", "WHAT IT IS & WHY AN INVESTIGATOR USES IT", "WHY ARTIFACT & INTERPRETATION LIMIT"],
        [
            [
                f"Live state ({summary['views']['live']} + {summary['views']['october-live']} Oct)",
                "Runtime stdout/JSON from wg, ip, ss, and journalctl. Establishes active wg0 interfaces, "
                "peer endpoints, handshake epochs, byte counters, routes, and active kernel/netns state at acquisition.",
                "Volatile kernel netlink state; vanishes on wg-quick down or reboot (15/15 -> 0/15). "
                "Saved copies preserve a checkpoint, not continued activity.",
            ],
            [
                f"Sanitized exports ({summary['views']['live-export']})",
                "Read-only guest exports of /etc/wireguard/wg0.conf, /var/lib/dpkg/status, dpkg.log, "
                "apt/history.log, journalctl, and timezone files. Links peer public keys, settings, and install/purge dates.",
                "Persistent host configuration and package records; survive teardown/reboot. "
                "Config or package presence alone never proves tunnel activation or traffic.",
            ],
            [
                f"Packet captures ({summary['views']['network']} + 2 pilot + {summary['views']['capture-stub']} stubs)",
                "VirtualBox NIC 2 and veth outer PCAPs. Establishes UDP handshake initiations (Type 1), "
                "responses (Type 2), keepalives (32 B), and encrypted transport flows even if guest files were wiped.",
                "Independent wire artifact outside guest tampering. Ciphertext hides app payload without "
                "matching RAM session keys; VirtualBox PCAP seconds lack absolute UTC anchor.",
            ],
            [
                f"Post-mortem disk ({summary['views']['post-snapshot-file']} paths / {summary['views']['post-snapshot-layer']} layers + 1 Oct VDI)",
                "Powered-off 4-layer VDI chains mapped via GPT/LVM to ext4 files, plus the 19.76 GB Oct offline VDI. "
                "Verifies whether wg0.conf, dpkg status, and install/purge logs persisted after shutdown.",
                "Non-volatile ext4 storage surviving power loss and abrupt crash (S4b). Targeted read checks "
                "allocated files only; absence in S5a does not exclude unallocated deleted blocks.",
            ],
            [
                f"Guest memory ({summary['views']['memory']} core + 3 traces)",
                "4.32 GB VirtualBox ELF64 guest-RAM dump (ubuntu-vmcore.elf) plus static/session-key scans. "
                "Recovers kernel static private scalars and active ChaCha20-Poly1305 session receiving keys.",
                "Only artifact class that defeats forward secrecy for an active session: decrypted 15 Session 1 "
                "packets. Applies to one Oct pilot session only; ended ~2 s before 2nd handshake.",
            ],
            [
                f"Rosenpass pilot ({summary['views']['rosenpass-pilot']} files)",
                "Post-quantum hybrid PSK artifacts: 524,160-B .public identities, process logs, UDP/9999 + WG PCAP, "
                "wg-lab.conf, release provenance, and controlled workload/truth.",
                "Documents PQC identity size, UDP/9999 handshake bursts, and dynamic kernel PSK injection "
                "(130.36 s rotation). No PSK bytes, RAM dump, or offline disk checkpoint exists.",
            ],
            [
                f"Clocks, actions & witnesses ({summary['views']['clock'] + summary['views']['lifecycle-action'] + summary['views']['peer-witness'] + summary['views']['provenance'] + summary['views']['manifest'] + summary['views']['evaluator-only']})",
                "Host/guest clock offsets, lifecycle-action logs, N1 negative UDP stimulus, peer HTTP/DNS "
                "witnesses, and SHA-256 manifests. Validates timeline bounds, chain of custody, and false-positive resistance.",
                "Control, provenance, and witness artifacts; kept outside analyzer inputs to avoid circular "
                "scoring. Administrative logs are not native guest VPN artifacts.",
            ],
        ],
        [114, 212, 181],
        font_size=7.2,
    )
    doc.paragraph(
        "Every path, recorded size, SHA-256 hash, observed summary, and interpretation across all 2,439 rows "
        "is preserved in artifact-content-index.csv and artifact-paths.csv.",
        size=8.3, color=MUTED,
    )

    doc.subsection("Linked pilot & validation records beyond formal 30-run analyzer inputs")
    doc.checked_table(
        ["FILE / RECORD", "WHAT IT IS & WHY IT MATTERS", "INTERPRETATION LIMIT"],
        [
            [
                "ubuntu-vmcore.elf + scan.json + decrypted-validation.json",
                "Oct VirtualBox ELF RAM core (4,317,911,596 B) and AEAD validation records. Proved kernel "
                "receiving keys at +60 B inside index entries decrypt Session 1 HTTP and DNS payloads.",
                "Covers Session 1 of one instrumented Oct pilot only; no formal 30-run or Rosenpass RAM dump exists.",
            ],
            [
                "ubuntu-offline-20261030-155319.vdi + verification.json",
                "19.76 GB post-shutdown Oct VDI. Extracted 132 files (456.68 MB), 54 system journals, shutdown "
                "messages, and 65/65 byte-identical copies of /tmp pilot/live files.",
                "Empty /etc/wireguard; /tmp files were earlier pilot copies, not post-shutdown state; 7-Zip Headers Error.",
            ],
            [
                "wg-rosenpass-20261103-234948/* + pilot-verification.json",
                "16 hash-verified Rosenpass v0.2.3 development pilot files comparing two installed PSK epochs "
                "and 8 UDP/9999 datagrams alongside WireGuard traffic.",
                "Secret PSKs excluded from public export; post-mortem persistence and RAM PSK extraction unmeasured.",
            ],
            [
                "wg-peer-<run>/* & ground-truth-manifest.json",
                "Independent peer HTTP (:18080) and DNS (:15353) endpoint witness bundles plus N1 stimulus.json. "
                "Supplies ground truth for evaluating analyzer precision and recall.",
                "Evaluator-only control data; excluded from frozen analyzer inputs and absent in real investigations.",
            ],
        ],
        [146, 200, 161],
        font_size=7.3,
    )

    # ------------------------------------------ Section 2: Claim levels
    doc.section("2  What the findings and artifacts support")
    doc.checked_table(
        ["CLAIM LEVEL", "MEASURED SUPPORT", "MEANING FOR AN INVESTIGATOR"],
        [
            [
                "Presence",
                f"Formal main {pkg_m['TP']} TP / {pkg_m['TN']} TN; Post-disk {disk_score['metrics']['package_installed']['TP']} TP / {disk_score['metrics']['package_installed']['TN']} TN (0 FP/FN)",
                "Software package or binary installed (dpkg/status, dpkg.log, or wg stderr absent/present); "
                "establishes capability only, never configuration or tunnel use.",
            ],
            [
                "Configuration",
                f"Formal main {cfg_m['TP']} TP / {cfg_m['TN']} TN; Post-disk {disk_score['metrics']['config_present']['TP']} TP / {disk_score['metrics']['config_present']['TN']} TN (0 FP/FN)",
                "Readable wg0.conf / wg-lab.conf tying tunnel IP, peer public key, and underlay endpoint; "
                "persists across reboots/purge, but does not establish activation or contact.",
            ],
            [
                "Activation",
                f"Formal live {overview['formal_live_wg0_listed']}/{overview['formal_live_checkpoints']} checkpoints (15/15 pre -> 0/15 post)",
                "Live wg0 interface, kernel rtnetlink driver, and wg0 routing entries in RAM; proves interface "
                "was brought up at acquisition, not that a handshake succeeded.",
            ],
            [
                "Handshake",
                f"Formal main {ini_m['TP']} TP / {ini_m['TN']} TN init/resp; 3/3 S4b post-restart TN; 21/21 TShark match",
                "Observed Type 1 initiation & correlated Type 2 response (plus mac1 candidate match and runtime "
                "latest-handshakes); endpoint state corroborates completion.",
            ],
            [
                "Activity",
                f"Formal main {trn_m['TP']} TP / {trn_m['TN']} TN; {tshark_totals['transport']} transport, {tshark_totals['keepalive']} keepalives",
                "Encrypted Type 4 transport packets & reciprocal wg-transfer byte counters; proves encrypted "
                "traffic volume/direction (32 B = empty keepalive), not plaintext content.",
            ],
            [
                "Inner Content",
                f"18 S2-S5b peer witnesses; {mem_val['authenticated_packets']} AEAD-decrypted Oct packets",
                "Controlled HTTP (/workload.bin 1,024 B) & DNS (pilot.test -> 10.239.0.2) verified in peer logs "
                "and inside AEAD-decrypted Session 1 RAM-key plaintext.",
            ],
            [
                "Context & Integrity",
                f"2,439 index rows; 33/33 TShark & 75/75 disk concordances; 22/30 subsecond clock OK",
                "Timezone rules, kernel uname, command stderr, VDI chain hashes, and N0/N1 negative controls; "
                "prevents false positives and anchors evidentiary integrity.",
            ],
        ],
        [92, 165, 250],
        font_size=7.2,
    )
    doc.paragraph(
        "A candidate MAC1 match links packet bytes to a possible receiver public key (which can be forged "
        "from public data) and does not authenticate the sender. An outer source IP is an underlay address; "
        "a WireGuard tunnel IP is a separate inner overlay address.",
        size=8.3, color=MUTED,
    )

    # ------------------------------------------ Section 3: Network & Address Roles
    doc.section("3  Packet-observed endpoints and address roles")
    doc.checked_table(
        ["CORPUS / SCENARIO", "OUTER SOURCE -> DEST", "TUNNEL IP & COUNTS"],
        [
            [
                "Formal Matrix (S1-S5b active)",
                "192.168.56.10:<ephemeral> <-> 192.168.56.20:51820",
                f"10.239.0.1 <-> 10.239.0.2  |  33 segments: {tshark_totals['initiation']} init, "
                f"{tshark_totals['response']} resp, {tshark_totals['keepalive']} keepalive, {tshark_totals['transport']} transport",
            ],
            [
                "Formal N1 Negative Control",
                "Host collector -> 192.168.56.1:51820",
                "No wg0 tunnel  |  22-byte non-WG UDP stimulus; 0 WG structures (0 FP)",
            ],
            [
                "October Plain-WG Pilot",
                "172.31.254.1:51821 <-> 172.31.254.2:51820",
                f"10.239.0.1 <-> 10.239.0.2  |  {oct_gt['capture_size']} B PCAP: 2 init, 2 resp, 3 keepalive, 13 transport",
            ],
            [
                "November Rosenpass Pilot",
                "172.31.254.1:9999 <-> :9999 (RP); :51821 <-> :51820 (WG)",
                f"10.239.0.1 <-> 10.239.0.2  |  {rosen_ver['rosenpass_port_packets']} UDP/9999 (4,928 B) + "
                f"1 init, 1 resp, 2 keepalive, 13 transport",
            ],
        ],
        [136, 173, 198],
        font_size=7.3,
    )

    doc.subsection("Address roles across lab topologies")
    doc.checked_table(
        ["ADDRESS ROLE", "OBSERVED VALUES", "HOW AN INVESTIGATOR READS IT"],
        [
            [
                "VM LAN / NAT Adapter",
                "enp0s3 DHCP address (varies by run and host network)",
                "VirtualBox management/SSH adapter used for evidence collection; never the WireGuard underlay or tunnel flow.",
            ],
            [
                "Underlay / Outer IP:Port",
                "192.168.56.10 / .20:51820 (formal); 172.31.254.1 / .2 (pilots)",
                "Outer IPv4/UDP transport endpoints visible in NIC 2 outer PCAPs and wg-endpoints.txt; subject to NAT/roaming.",
            ],
            [
                "WireGuard Tunnel IP",
                "10.239.0.1/32 (client), 10.239.0.2/32 (server)",
                "Inner overlay addresses on wg0 (configs, ip addr, routes, peer witnesses, and decrypted inner IPv4 headers).",
            ],
        ],
        [118, 175, 214],
        font_size=7.4,
    )

    # ------------------------------------------ Section 4: Complete Artifact Catalog
    doc.section("4  Detailed artifact catalog: origin, contents, and investigator use")
    doc.paragraph(
        "Each subsection below documents every file class in the 2,439-row index: its exact origin, "
        "internal schema and observed values (with linux-S2-03, S5b, Oct, and Rosenpass examples), "
        "why it behaves as a forensic artifact across lifecycle events, and how investigators use it.",
        size=8.6,
    )

    # 4.1 Live Collection Artifacts
    doc.subsection("4.1  Live collection files (vm-data/wg-live-<run>[-pre/-post]/, 1,170 formal + 56 Oct rows)")
    doc.checked_table(
        ["FILE / SOURCE", "WHAT IT IS & WHAT IS INSIDE", "WHY ARTIFACT & USE", "LIMIT"],
        [
            [
                "wg-interfaces.txt\n(wg show interfaces)",
                f"Plaintext list of active WG netdevs. Contains 'wg0' in {overview['formal_live_wg0_listed']}/45 formal "
                "checkpoints (15 pre + 6 S1/S2) and both Oct netns; empty in 24/45.",
                "Volatile kernel netlink artifact. Proves a WireGuard device is instantiated in kernel RAM at collection "
                "(15/15 pre -> 0/15 post).",
                "Ephemeral; empty output after wg-quick down or reboot never disproves prior use.",
            ],
            [
                "wireguard-links.txt\n(ip -d link show type wireguard)",
                "Rtnetlink interface attributes. S2-03: '4: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 ... wireguard'. "
                "Present in 21/45 checkpoints.",
                "Kernel network-stack artifact independent of wg tool. Confirms interface flags, MTU 1420, and kernel "
                "wireguard driver link.",
                "Volatile; disappears completely once interface is deleted or VM restarts.",
            ],
            [
                "wg-public-key.txt\n(wg show all public-key)",
                "Tab-delimited '<iface>\\t<44-char base64 pubkey>'. Indexed as sha256:<12-hex> (e.g., S2-03 sha256:9afb4294c21b; "
                "Oct sha256:a40fa59061af).",
                "Runtime cryptographic identity artifact. Lets investigators match live RAM interface to wg0.conf and "
                "PCAP mac1 receiver key.",
                "Public key only; reveals no private key, PSK, or human operator identity.",
            ],
            [
                "wg-endpoints.txt\n(wg show all endpoints)",
                "Tab-delimited '<iface>\\t<peer_pubkey>\\t<ip:port>'. S2-03: '192.168.56.20:51820' (21/45); "
                "Oct netns: '172.31.254.2:51820' / '.1:51821'.",
                "Active peer-table artifact. Shows the actual remote underlay IP:port currently bound in kernel peer "
                "struct, corroborating PCAP direction.",
                "Runtime snapshot; roams with NAT/peer IP changes and vanishes on teardown.",
            ],
            [
                "wg-latest-handshakes\n.txt (wg show all)",
                "Tab-delimited '<iface>\\t<peer_pubkey>\\t<unix_sec>'. S2-03: '1794284668' (2026-11-10T04:24:28Z); "
                "Oct: '1793374738' (2026-10-30T15:38:58Z); '0' if never.",
                "Volatile Noise session artifact. Proves kernel completed a handshake and pins the latest session "
                "rekey epoch at second resolution.",
                "Requires remote peer & clock corroboration; overwritten by each rekey.",
            ],
            [
                "wg-transfer.txt\n(wg show all transfer)",
                "Tab-delimited '<iface>\\t<peer_pubkey>\\t<rx>\\t<tx>'. S2-03: '1852 / 1124' B; S1 (no app): '92 / 244' B; "
                "Oct client '2080/1104' vs server '1104/2080'.",
                "Kernel counter artifact. Proves bidirectional encrypted byte volume; reciprocal rx/tx totals across "
                "peers corroborate real exchange.",
                "Counts outer WireGuard payload bytes only; never reveals inner protocol/app.",
            ],
            [
                "interface-addresses\n.json (ip -j addr)",
                "JSON interface list with MAC, flags, IPv4/IPv6 addr_info. S2-03 (4 ifaces): lo, enp0s3 (10.0.2.15), "
                "enp0s8 (192.168.56.10), wg0 (10.239.0.1/32).",
                "Volatile IP-layer artifact. Separates management NAT, underlay NIC, and VPN tunnel IP at acquisition "
                "time.",
                "Local OS assignment snapshot; omits upstream public NAT IP.",
            ],
            [
                "routes.json\n(ip -j route show table all)",
                f"JSON routing tables. Inactive: 18 routes; active ({overview['formal_live_wg0_routes']}/45): 21 routes "
                "adding wg0 dst 10.239.0.2, local 10.239.0.1, ff00::/8.",
                "Kernel FIB artifact. Proves target traffic was actually routed into wg0 (split vs full tunnel) rather "
                "than bypassing over enp0s3.",
                "Ephemeral routing state; removed immediately on wg-quick down.",
            ],
            [
                "udp-sockets.txt\n(ss -uanp)",
                f"Active userspace-attributed UDP socket table (avahi, cups, systemd-resolve). 8 rows inactive, "
                f"10 active ({udp_active}/45); ':51820' absent in {45 - udp_51820}/45 formal runs.",
                "Negative-inference trap artifact. Proves kernel WireGuard client sockets can be active without "
                "exposing ':51820' in standard ss -uanp output.",
                "Absence of :51820 in ss NEVER excludes an active kernel WireGuard tunnel.",
            ],
            [
                "journal-wireguard.txt\n(journalctl -b --grep)",
                f"Current-boot filtered journal (-b). {journal_3}/45 checkpoints have 3 lines (module 'WireGuard 1.0.0 "
                f"loaded', copyright, NetworkManager 'new WireGuard device'); {journal_1}/45 (N0/N1, S0, & post-reboot "
                "S4a/S4b) have 1 header line.",
                "In-boot persistent log artifact. Survives wg-quick down (S3), delete (S5a), and purge (S5b) within "
                "the same boot, while dropping after reboot (S4a/S4b).",
                "Scoped to current boot (-b), journald retention, and grep keyword filter.",
            ],
            [
                "network-namespaces\n.txt (ip netns list)",
                "List of named Linux network namespaces. Empty (0) in 45/45 formal runs; lists 'wf-c-cb2ac5d7' & "
                "'wf-s-cb2ac5d7' in Oct pilot.",
                "Container/isolation discovery artifact. Uncovers hidden VPN interfaces inside namespaces when host "
                "'wg show' looks completely empty.",
                "Lists named ip-netns only; unnamed container PIDs require lsns.",
            ],
            [
                "acquisition-start /\nend-utc.txt, clock-utc.txt,\nuname.txt",
                "Second-resolution UTC bracket strings (e.g. 2026-11-10T04:25:34Z) and uname -a "
                "('6.8.0-31-generic' formal; '7.0.0-38-generic' Oct).",
                "Collection context & OS metadata. Brackets command execution time and identifies kernel ABI for "
                "struct offsets in memory forensics.",
                "Second-resolution guest clock; validate drift with clock-*.json.",
            ],
            [
                "*.error.txt / *-error.txt\n(11 stderr files/bundle)",
                f"Command stderr logs (495 formal rows, 270 wg-*). 450/495 empty; {wg_err_notfound}/270 wg-* stderr "
                "files (N0/N1 + S5b-post) say 'wg: command not found'.",
                "Collection-status artifact. Distinguishes 'wireguard-tools absent/purged' from 'installed with no "
                "active tunnel'.",
                "Tool execution diagnostic only; never positive WireGuard proof.",
            ],
            [
                "manifest.json\n(45 formal + 2 pilot)",
                "JSON inventory created at end of Collect-LinuxLive.sh: acquisition_type, kernel, memory_status, "
                "and filenames, byte sizes, SHA-256 hashes (26/56/16 files).",
                "Chain-of-custody artifact. Verifies copied workstation bundle matches live guest collection "
                "byte-for-byte.",
                "Hash seal on collector outputs; does not validate semantic truth.",
            ],
        ],
        [106, 161, 142, 98],
        font_size=6.9,
    )

    # 4.2 Sanitized Host Exports
    doc.subsection("4.2  Sanitized host exports (vm-data/wg-pilot-<run>[-pre/-post]/, 306 files + 45 manifests)")
    doc.checked_table(
        ["GUEST SOURCE", "WHAT IT IS & WHAT IS INSIDE", "WHY ARTIFACT & USE", "LIMIT"],
        [
            [
                "/etc/wireguard/\nwg0.conf (36/45)",
                f"Redacted wg-quick INI config (guest mode 0o600): Address=10.239.0.1/32, AllowedIPs=10.239.0.2/32, "
                f"Endpoint=192.168.56.20:51820, Keepalive=25. {cfg_sub} have Interface PublicKey sub; "
                f"{cfg_rem} (S5b-post) say 'PrivateKey removed'.",
                "Primary static configuration artifact. Links tunnel IPs, peer identity, and endpoint; survives "
                "wg-quick down (S3), reboots (S4a/b), and apt-get purge (S5b).",
                "Config on disk never proves tunnel activation; absent in 9 (N0/N1, S5a-post).",
            ],
            [
                "/var/lib/dpkg/status\n(45/45 exports)",
                f"Debian/Ubuntu active package state DB (~1.62 MB). 'Package: wireguard-tools', 'Status: install ok "
                f"installed', 'Version: 1.0.20210914-1ubuntu4' in {dpkg_inst}/45; absent in {dpkg_abs}/45 (N0/N1, S5b-post).",
                "Authoritative current software-presence artifact. Proves whether wireguard-tools was installed at "
                "checkpoint; distinguishes S5a (present) from S5b (purged).",
                "Current state snapshot only; purged packages vanish from this DB.",
            ],
            [
                "/var/log/dpkg.log\n(45/45 exports)",
                "Low-level dpkg transition log (~871 KB). 36 exports have 7 wireguard-tools lines (install -> unpacked -> "
                "configure -> installed); 3 S5b-post have 15 lines (+ remove/purge); 6 N0/N1 have 0.",
                "High-persistence historical artifact. Survives both config deletion (S5a) AND apt-get purge (S5b), "
                "preserving exact install and purge timestamps.",
                "Historical action log; proves past package changes, not tunnel traffic.",
            ],
            [
                "/var/log/apt/history.log\n(45/45 exports)",
                "High-level APT transaction log (~82 KB). 36 exports record 'apt-get install -y wireguard-tools=1.0.20210914-1ubuntu4'; "
                "3 S5b-post add 'Commandline: apt-get purge -y wireguard-tools'.",
                "Operator-intent artifact. Shows exact APT commands and timestamps used to deploy or intentionally "
                "scrub WireGuard tooling.",
                "Records APT actions only; manual dpkg or source builds bypass it.",
            ],
            [
                "journalctl export\n(evidence/var/log/\nsyslog, 45/45)",
                "Filtered 7-day cross-boot WireGuard-keyword JSON->syslog export. 36/45 (all S1-S5b, including "
                "post-reboot S4a/S4b & post-purge S5b) hold 3 lines; 9/45 (6 N0/N1 + 3 S0 never activated) hold 0.",
                "Persistent cross-boot kernel/service artifact (when /var/log/journal exists). Proves kernel loaded "
                "wireguard module even after reboot or package purge.",
                "Filtered export; omits unrelated events and depends on retention.",
            ],
            [
                "/etc/timezone & zoneinfo/\nAmerica/New_York",
                "Plaintext zone name ('America/New_York') and 3,552-byte TZif binary rules (45/45). Explains local timestamps "
                "such as EST (-05:00) vs UTC.",
                "Forensic timeline normalization artifact. Prevents 5-hour misinterpretation when comparing local "
                "dpkg/syslog stamps against UTC PCAPs.",
                "OS time-conversion context only; not a VPN indicator.",
            ],
            [
                "export-manifest.json\n(45/45 exports)",
                "JSON provenance log: source paths, export paths, source_sha256, export_sha256, transforms "
                "(key redactions), and runtime_inventory.",
                "Sanitization & integrity artifact. Verifies logs/status exports are byte-identical to guest and "
                "documents redacted wg0.conf transformations.",
                "Triage export manifest, not a full disk image or deleted-file search.",
            ],
        ],
        [106, 161, 142, 98],
        font_size=6.9,
    )

    # 4.3 Network Packet Captures & Control / Witness / Clock Files
    doc.subsection("4.3  Network captures, clock bounds, peer witnesses, and provenance (lifecycle-study/<run>/)")
    doc.checked_table(
        ["FILE / GROUP", "WHAT IT IS & WHAT IS INSIDE", "WHY ARTIFACT & USE", "LIMIT"],
        [
            [
                "outer.pcap; outer-before /\nafter-restart.pcap (33)",
                f"Classic PCAP from VirtualBox NIC 2. TShark verified {tshark_totals['initiation']} WG Type 1 "
                f"(148 B), {tshark_totals['response']} Type 2 (92 B), {tshark_totals['keepalive']} keepalives (32 B), "
                f"{tshark_totals['transport']} transport (e.g. 1,120 B).",
                "Independent wire-level artifact outside guest control. Proves handshake structure, sender/receiver "
                "index links, mac1 candidate key, and encrypted traffic even after S5a/S5b.",
                "VirtualBox clock lacks UTC anchor; ciphertext hides payload. S4b outer.pcap (44 B) is a stub.",
            ],
            [
                "capture.json &\ncapture-after-restart\n.json (33)",
                "Host trace metadata: nic_number=2, trace_start_utc, trace_stop_utc, pcap_bytes (~3.0 MB), pcap_sha256.",
                "Capture provenance artifact. Binds PCAP bytes to a specific VM interface, SHA-256, and host UTC "
                "observation window.",
                "Window bounds only; does not convert relative PCAP seconds to UTC.",
            ],
            [
                "clock-before/after.json &\npeer-clock-*.json (102)",
                f"10 bracketed SSH clock samples before/after each run: guest_minus_host_ms (~38-111 ms client; "
                f"~149-171 ms peer) and half_RTT (<6 ms). {subsec_qual}/30 runs subsecond-qualified.",
                "Cross-device timeline calibration artifact. Quantifies VM clock drift so investigators know when "
                "subsecond event ordering across client and peer is valid.",
                "Qualifies host/guest OS clocks, NOT VirtualBox PCAP header timestamps.",
            ],
            [
                "client-setup/handshake/\nworkload.json (63 files)",
                "Client stage records: pinned version, config mode 0o600, runtime wg0 state, HTTP GET 1,024 B "
                "(sha256:785b0751...), DNS pilot.test -> 10.239.0.2.",
                "Lab control & stage-gate witness. Separates pre-workload handshake (S1) from post-workload "
                "application state (S2) in evaluator analysis.",
                "Controlled lab metadata; kept outside analyzer inputs.",
            ],
            [
                "wg-peer-<run>/*, peer-state\n& peer-activation (228+42)",
                "Independent peer-side witness: HTTP/DNS events.jsonl, summary.json, 1,024-B workload.bin, "
                "manifest.sha256, and peer wg0 endpoints/transfer counters.",
                "Remote endpoint corroboration artifact. Independently confirms handshake completion, reciprocal "
                "transfer bytes, and decrypted tunnel delivery.",
                "Evaluator-only witness; real forensic targets rarely have cooperating peers.",
            ],
            [
                "lifecycle-action.json, apt-purge,\nreboot-command, stimulus.json",
                "Action & negative-control logs: S5a unlink paths, S5b 55-line apt-get purge log, S4a/S4b boot_id "
                "change, and N1 22-byte non-WG UDP to :51820 (expected_wireguard=False).",
                "Experimental ground-truth & falsification artifacts. Proves exact destructive actions and tests "
                "whether port-51820 noise triggers false positives.",
                "Lab instrumentation only; excluded from frozen analyzer inputs.",
            ],
            [
                "run-manifest, verification,\ndisk-chain, vbox-*, notes",
                "Run acceptance checks (9-18 checks/run), snapshot UUIDs, VBox VM metadata (WGCleanENV), "
                "4-layer VDI hashes, and operator/review notes.",
                "Reproducibility & admissibility artifact. Verifies snapshot lineage, VM identity, and run validity "
                "(rejecting 4 invalid attempts).",
                "Provenance metadata; not direct guest WireGuard evidence.",
            ],
        ],
        [106, 161, 142, 98],
        font_size=6.9,
    )

    # 4.4 Post-Mortem Static Disk Artifacts
    doc.subsection("4.4  Post-mortem disk artifacts (15 formal VDI chains + 75 ext4 checks + Oct VDI)")
    doc.checked_table(
        ["DISK / GUEST PATH", "WHAT IT IS & WHAT IS INSIDE", "WHY ARTIFACT & USE", "LIMIT"],
        [
            [
                "4-layer VDI chain\n(60 post-snapshot-layer)",
                "Powered-off VirtualBox differencing hierarchy: Base 7.74 GB -> v2 111.15 MB -> v3 96.47 MB -> "
                "post-run diff 191.89-495.98 MB; GPT/LVM root_lv 130.99 GB (31,231 extents, 4 KB ext4 blocks).",
                "Full non-volatile storage artifact. Read-only overlay reconstruction lets examiners inspect raw disk "
                "blocks safely without booting or altering evidence.",
                "Top VDI alone is incomplete; targeted reader inspects allocated files only.",
            ],
            [
                "/etc/wireguard/\nwg0.conf (ext4, 15 runs)",
                "Actual unredacted guest config inside ext4 (242 B, SHA-256 compared read-only without printing key). "
                "Present 12/15 (S3, S4a, S4b, S5b); absent 3/3 in S5a.",
                "Persistent disk config artifact. Proves wg0.conf survives poweroff, abrupt crash (S4b), AND "
                "apt-get purge (S5b); matched post-export SHA-256 15/15.",
                "Absent allocated file in S5a does not exclude deleted unallocated blocks.",
            ],
            [
                "/var/lib/dpkg/status\n(ext4 post-disk, 15 runs)",
                "On-disk package state DB: wireguard-tools installed in 12/15 (1,618,009 B); absent in 3/3 S5b "
                "(1,616,835 B). Scored 12 TP / 3 TN / 0 FP / 0 FN.",
                "Post-mortem current-software artifact. Establishes at poweroff whether WireGuard tooling remained "
                "installed on the machine.",
                "Current state only; package purge removes the stanza.",
            ],
            [
                "/var/log/dpkg.log &\n/var/log/apt/history.log",
                "On-disk plaintext logs: ~871 KB dpkg.log and ~82 KB history.log. Retained in 15/15 post snapshots, "
                "including install + purge records in 3/3 S5b.",
                "Critical anti-tamper post-mortem artifact. Proves wireguard-tools was previously installed and used "
                "even after S5b purge or S5a config deletion.",
                "Historical log; proves install/purge events, not active tunnel use.",
            ],
            [
                "/etc/timezone\n(ext4 post-disk, 15 runs)",
                "17-byte allocated ext4 file containing 'America/New_York', retained in 15/15 snapshots; matched "
                "post-export hash 15/15.",
                "Post-mortem time-context artifact. Required to convert local timestamps in on-disk logs (dpkg.log, "
                "history.log) accurately to UTC.",
                "OS configuration context only.",
            ],
            [
                "ubuntu-offline-20261030\n-155319.vdi (Oct, 19.76 GB)",
                f"Standalone post-shutdown VDI ({oct_vdi_manifest['destination_length_bytes']:,} B). Extracted "
                f"{oct_offline_ver['extracted_files']} files (456.68 MB), 54 journals (65,659 entries), "
                "systemd-logind shutdown (15:52:56Z), and /tmp pilot/live copies.",
                "Integrated post-mortem Oct artifact. Retained wireguard-tools binaries/logs, 5 module-load events, "
                "and 65/65 byte-identical copies of earlier pilot bundles.",
                "/etc/wireguard empty; /tmp copies are not live state; 7-Zip Headers Error & 32 journal warnings.",
            ],
        ],
        [106, 161, 142, 98],
        font_size=6.9,
    )

    # 4.5 Rosenpass Pilot Artifacts
    doc.subsection("4.5  Rosenpass-assisted WireGuard pilot artifacts (wg-rosenpass-20261103-234948/, 16 files)")
    doc.checked_table(
        ["FILE", "WHAT IT IS & WHAT IS INSIDE", "WHY ARTIFACT & USE", "LIMIT"],
        [
            [
                "client.rosenpass.public &\nserver.rosenpass.public",
                f"Two {rosen_ver['rosenpass_public_key_sizes']['client']:,}-byte binary post-quantum static public "
                "identity files (distinct from 32-byte WG Curve25519 keys).",
                "Distinctive PQC identity artifact. Their ~512 KB size immediately flags Rosenpass hybrid key "
                "exchange infrastructure on a host.",
                "Public key material only; contains no PSK or WireGuard private key.",
            ],
            [
                "client/server.rosenpass.\nstdout.log & stderr.log",
                "Daemon stdout/stderr. Each stdout has 2 'output-key peer ... key-file .../rp.psk exchanged' lines "
                "and 0 'stale' lines; stderr files are empty.",
                "Process-activity artifact. Proves Rosenpass ran, bound to wg0, targeted /run/*.rp.psk, and "
                "completed two PSK exchange epochs.",
                "Process log notification; PSK equality comes from separate endpoint checks.",
            ],
            [
                "traffic.pcap\n(11,650 B, sha256:87b77e2f...)",
                f"Outer namespace capture: {rosen_ver['rosenpass_port_packets']} UDP/9999 datagrams (two 4-pkt "
                f"groups, {rosen_ver['rosenpass_udp_payload_bytes']:,} B) + WG 1 init, 1 resp, 2 keepalive, 13 transport.",
                "Hybrid network signature artifact. Shows PQC UDP/9999 exchange bursts preceding WG UDP/51820 "
                "handshakes on the wire.",
                "Port/size association only; neither UDP/9999 nor WG payload is decrypted.",
            ],
            [
                "wg-lab.conf, tool-provenance,\nofficial-release.json",
                f"Redacted WG config (10.239.0.1/32 -> .2/32, no PresharedKey= line) + Rosenpass {rosen_prov['version']} "
                f"tar SHA-256 ({rosen_prov['archive_sha256'][:12]}...) & binary hash.",
                "Config & provenance artifact. Demonstrates Rosenpass injects PSKs dynamically into kernel ('wg set') "
                "without persisting static PSK lines in wg.conf.",
                "Same-source GitHub digest check, not publisher GPG signature.",
            ],
            [
                "workload.bin, dns-events,\n_*logs, ground-truth, manifest",
                f"1,024-B HTTP workload (GET 200 in _http.log), 1 pilot.test DNS query, 9-event ground truth "
                f"({rosen_ver['observed_rotation_seconds']} s PSK rotation), 16-file manifest.",
                "End-to-end validation & integrity artifact. Corroborates tunnel usability under rotated PQC PSKs "
                "and seals all 16 source hashes.",
                "Truth excludes secret PSK bytes; no Rosenpass RAM or disk capture exists.",
            ],
        ],
        [106, 161, 142, 98],
        font_size=6.9,
    )

    # 4.6 Memory Core & Decryption Artifacts
    doc.subsection("4.6  Guest memory core & authenticated decryption artifacts (vmcore-20261030-223841/)")
    doc.checked_table(
        ["FILE", "WHAT IT IS & WHAT IS INSIDE", "WHY ARTIFACT & USE", "LIMIT"],
        [
            [
                "ubuntu-vmcore.elf +\nmanifest.json",
                f"{vmcore_manifest['core_size_bytes']:,}-byte VirtualBox ELF64 guest-RAM snapshot ({mem_scan['pt_load_segments']} "
                "PT_LOAD segments, 4,096 MiB VM, acquired 15:38:42-15:38:56Z). Holds kernel noise_static_identity & "
                "noise_keypair structs.",
                "Unique forward-secrecy-breaking artifact. Active RAM retains both static scalars AND ephemeral "
                "ChaCha20-Poly1305 receiving keys needed to decrypt live sessions.",
                "Captures active volatile RAM only; ended ~2 s before 2nd WG handshake.",
            ],
            [
                "scan.json &\nstatic-private-keys (ACL)",
                f"Static-key scan output: client scalar at file offset 834,009,188 (phys 0x31b91e38); server at "
                f"1,230,420,068 (0x4959de38) & 1,597,361,412 (0x5f38f2d8); raw keys ACL-restricted.",
                "Cryptographic ownership artifact. Proves the VM kernel actually held the clamped static private "
                "scalars matching wg-public-key.txt.",
                "Static keys alone cannot decrypt old/captured traffic (WireGuard forward secrecy).",
            ],
            [
                "decryption-attempt.json\n& decrypted-validation\n.json",
                f"Tested {mem_attempt['candidate_keys_tested']:,} nearby 32-B candidates. Found type-2 keys (+60 B from "
                f"idx 0x538ad27b @ 0x32142058; 0xac59861d @ 0x1062f1058). Authenticated {mem_val['authenticated_packets']} pkts: "
                "2 keepalive, 11 TCP (:18080), 2 UDP (:15353).",
                "Plaintext-recovery proof artifact. Confirms pkt 13 holds exact 1,024-B workload.bin and pkts 18-19 "
                "hold pilot.test -> 10.239.0.2 without exporting secrets.",
                "Applies strictly to Session 1 of Oct pilot; cannot decrypt Session 2 or Rosenpass.",
            ],
        ],
        [106, 161, 142, 98],
        font_size=6.9,
    )

    # ------------------------------------------ Section 5: Investigative Highlights
    doc.section("5  Investigative highlights across scenarios")
    doc.checked_table(
        ["ID", "SCENARIO / ARTIFACT", "KEY OBSERVATION & WHY IT MATTERS TO AN INVESTIGATOR"],
        [
            [
                "H001",
                "Formal matrix main score (30 runs)",
                "Package 24/6, config 24/6, initiation 21/9, response 21/9, transport 18/12 with 0 FP / 0 FN "
                "under predefined run units; proves narrow rule precision without false claims.",
            ],
            [
                "H002",
                "S3 teardown & S4a/b reboots",
                "Live wg0 & wg0 routes fell 15/15 -> 0/15, yet wg0.conf, dpkg/status, and persistent boot/system "
                "journals survived; live absence after reboot never disproves prior tunnel use.",
            ],
            [
                "H003",
                "S5a manual file deletion",
                "Deleting wg0.conf, client.key, client.pub removed live wg0 and allocated ext4 config (0/3), "
                "yet dpkg/status, dpkg.log, apt/history.log, and outer.pcap still proved install and traffic.",
            ],
            [
                "H004",
                "S5b apt-get purge",
                "Purging wireguard-tools broke 'wg' CLI (45/270 stderr) and cleared dpkg/status (0/3), yet "
                "/etc/wireguard/wg0.conf (3/3) and dpkg/apt install+purge logs (3/3) remained intact on ext4.",
            ],
            [
                "H005",
                "N1 UDP/51820 negative control",
                "22 non-WireGuard UDP bytes sent to port 51820 produced 0 WG claims; proves port numbers alone "
                "are insufficient without WireGuard packet structure validation.",
            ],
            [
                "H006",
                "udp-sockets.txt negative trap",
                "ss -uanp omitted ':51820' in 45/45 formal client runs even while wg0 transferred traffic; "
                "socket listings cannot be used to rule out kernel WireGuard.",
            ],
            [
                "H007",
                "Memory static vs session keys",
                "Static scalars verified peer identity (scan.json), while ephemeral receiving keys inside "
                "noise_keypair unlocked 15 Session 1 packets (13 valid IPv4 + 2 empty keepalives).",
            ],
            [
                "H008",
                "Rosenpass PQC footprint",
                "Left 524,160-B .public keys, 2x4 UDP/9999 bursts (4,928 B), and stdout exchanged logs, while "
                "wg-lab.conf held no PresharedKey= because Rosenpass injects PSKs directly into RAM.",
            ],
        ],
        [40, 128, 339],
        font_size=7.3,
    )

    # ------------------------------------------ Section 6: Independent checks & limits
    doc.section("6  Independent checks, clock bounds, and case limits")
    doc.checked_table(
        ["CHECK", "MEASURED RESULT", "WHY IT MATTERS"],
        [
            [
                "TShark 4.2.2 PCAP audit",
                f"33/33 formal segments matched ({tshark_totals['initiation']} init, {tshark_totals['response']} resp, "
                f"{tshark_totals['keepalive']} keepalive, {tshark_totals['transport']} transport); Oct & RP matched.",
                "Independently validates WireGuard packet dissection against a second parser; does not prove peer auth.",
            ],
            [
                "Ext4 reader & 7-Zip check",
                f"75/75 formal disk/export path checks matched (12 TP / 3 TN); 5/5 prior LV files matched 7-Zip.",
                "Confirms read-only VDI-chain GPT/LVM/ext4 extraction reproduces exact guest file hashes.",
            ],
            [
                "Manifest & hash checks",
                "59/59 Oct live+core+PCAP; 65/65 Oct offline /tmp files; 16/16 Rosenpass; 45+45 formal manifests.",
                "Supports copy integrity from guest acquisition to workstation; VDI bytes not rehashed in later read.",
            ],
            [
                "Clock-offset qualification",
                f"{subsec_qual}/30 formal runs met <=50 ms half-RTT & <=100 ms shift; 8 failed; 33/33 PCAPs unanchored.",
                "Prevents false timeline precision across hosts and marks VirtualBox PCAP seconds unanchored to UTC.",
            ],
            [
                "Memory AEAD validation",
                f"Core SHA-256 matched; {mem_attempt['candidate_keys_tested']:,} keys tested; {mem_val['authenticated_packets']}/15 "
                "Session 1 pkts authenticated with valid IPv4 checksums.",
                "Proves exact HTTP workload (pkt 13) and DNS answer (pkt 19) cryptographically without leaking secrets.",
            ],
            [
                "Rosenpass provenance",
                f"v0.2.3 archive SHA-256 matched GitHub ({rosen_prov['archive_sha256'][:12]}...); 2 PSK epochs "
                f"{rosen_ver['observed_rotation_seconds']} s apart.",
                "Confirms binary provenance and PSK rotation interval; public export cannot recompute secret PSK equality.",
            ],
        ],
        [116, 198, 193],
        font_size=7.3,
    )
    doc.paragraph(
        "Limit: VirtualBox PCAP packet seconds begin near 0 and have no verified absolute UTC origin; "
        "do not cite raw PCAP timestamps as UTC wall-clock times.",
        size=8.3, color=MUTED, space_after=4,
    )
    doc.paragraph(
        "Limit: No Rosenpass RAM/disk image, no formal 30-run RAM capture, and no Windows VM or .conf.dpapi "
        "evidence exist in this workspace; post-mortem deleted-block carving was not performed.",
        size=8.3, color=MUTED,
    )

    # ------------------------------------------ Section 7: Timelines & Lifecycle Persistence
    doc.section("7  Lifecycle persistence and corroborated pilot timelines")
    doc.subsection("7a  Artifact persistence across the ten formal Linux scenarios (3 repeats each)")
    doc.checked_table(
        ["SCENARIO (3 RUNS EA.)", "LIVE wg0", "wg0.conf", "DPKG STATUS", "DPKG/APT LOGS", "OUTER PCAP"],
        [
            ["N0 (clean baseline)", "0/3", "0/3", "0/3", "0/3 WG lines", "0/3 WG (neg ctrl)"],
            ["N1 (non-WG UDP :51820)", "0/3", "0/3", "0/3", "0/3 WG lines", "0/3 WG (22-B noise)"],
            ["S0 (install + config only)", "0/3", "3/3", "3/3", "3/3 install", "0/3 WG packets"],
            ["S1 (handshake, no app)", "3/3", "3/3", "3/3", "3/3 install", "3/3 init+resp+ka"],
            ["S2 (handshake + HTTP/DNS)", "3/3", "3/3", "3/3", "3/3 install", "3/3 init+resp+trans"],
            ["S3 (wg-quick down)", "3/3 -> 0/3", "3/3 (live+disk)", "3/3 (live+disk)", "3/3 install", "3/3 main active"],
            ["S4a (normal reboot)", "3/3 -> 0/3", "3/3 (live+disk)", "3/3 (live+disk)", "3/3 install", "3/3 main active"],
            ["S4b (abrupt poweroff)", "3/3 -> 0/3", "3/3 (live+disk)", "3/3 (live+disk)", "3/3 install", "3/3 pre; 0/3 post"],
            ["S5a (delete wg0.conf/keys)", "3/3 -> 0/3", "3/3 -> 0/3", "3/3 (live+disk)", "3/3 install", "3/3 main active"],
            ["S5b (apt-get purge)", "3/3 -> 0/3", "3/3 (disk intact)", "3/3 -> 0/3", "3/3 inst+purge", "3/3 main active"],
        ],
        [124, 62, 74, 72, 79, 96],
        font_size=7.0,
    )

    doc.subsection("7b  Corroborated pilot timelines (October WG + Memory & November Rosenpass, UTC)")
    doc.checked_table(
        ["TIME (UTC)", "PILOT / EVENT", "CORROBORATED ARTIFACT OBSERVATION"],
        [
            ["2026-10-30T15:38:33.94Z", "Oct WG / Session 1", "PCAP pkts 4-5 init/resp (172.31.254.1:51821 <-> .2:51820); peer handshake ok."],
            ["2026-10-30T15:38:34.35Z", "Oct WG / Workload", "HTTP 1,024-B workload.bin (pkt 13 decrypted) & DNS pilot.test -> 10.239.0.2 (pkts 18-19)."],
            ["2026-10-30T15:38:42-56Z", "Oct WG / RAM Core", "4.32 GB ubuntu-vmcore.elf dumped; captured static scalars & Session 1 receiving keys."],
            ["2026-10-30T15:38:58.66Z", "Oct WG / Session 2", "PCAP pkts 36-37 2nd handshake (~2 s AFTER core ended); Session 2 keys not in core."],
            ["2026-10-30T15:39:13-14Z", "Oct WG / Live", "56 live netns files collected: wg-latest-handshakes=1793374738, transfer 2080/1104."],
            ["2026-10-30T15:52:56Z", "Oct WG / Shutdown", "System journal records systemd-logind power-down; 19.76 GB offline VDI copied 15:53-15:54Z."],
            ["2026-11-03T16:50:18.08Z", "Rosenpass / Start", "client/server Rosenpass v0.2.3 started; epoch 1 PSK installed BEFORE 1st WG handshake (16:50:18.40Z)."],
            ["2026-11-03T16:50:19.14Z", "Rosenpass / Workload", "1,024-B HTTP GET 200 (_http.log) & DNS pilot.test -> 10.239.0.2 (dns-events.jsonl)."],
            ["2026-11-03T16:52:28.70Z", "Rosenpass / Epoch 2", "2nd distinct matched PSK installed 130.364682 s later; 2nd exchanged stdout logged; no 2nd WG handshake."],
        ],
        [118, 108, 281],
        font_size=7.2,
    )

    # ------------------------------------------ Section 8: Cross-artifact correlations
    doc.section("8  Cross-artifact correlations and diagnostic triangulation")
    doc.checked_table(
        ["ARTIFACT PAIR / TRIAD", "CORROBORATED LINK", "FORENSIC VALUE & LIMIT"],
        [
            [
                "wg0.conf + wg-public-key.txt\n+ PCAP mac1",
                "Config -> live netlink identity -> outer handshake bytes",
                "Connects static setup to active RAM interface and wire handshakes; mac1 alone does not authenticate sender.",
            ],
            [
                "Client wg-transfer.txt +\npeer-state.json + PCAP",
                "Reciprocal rx/tx byte counters (e.g. 1852/1124 vs 1124/1852)",
                "Proves bidirectional encrypted exchange across both endpoints even when inner payload is ciphertext.",
            ],
            [
                "ubuntu-vmcore.elf +\ntraffic.pcap + workload.bin",
                "Index hits (0x538ad27b / 0xac59861d) -> AEAD plaintext",
                "Authenticates 15 encrypted transport frames to exact HTTP/DNS application bytes without exporting secrets.",
            ],
            [
                "dpkg/status + dpkg.log +\n/etc/wireguard/wg0.conf",
                "Installed DB vs append-only logs vs config on ext4",
                "Distinguishes config wipe (S5a: status stays, conf gone) from tool purge (S5b: status gone, conf & logs stay).",
            ],
            [
                "N1 stimulus.json +\nouter.pcap (port 51820)",
                "22-byte non-WG UDP on 51820 -> 0 WG findings",
                "Prevents investigators from mistaking arbitrary port-51820 UDP traffic for WireGuard protocol activity.",
            ],
        ],
        [124, 158, 225],
        font_size=7.2,
    )

    # ------------------------------------------ Section 9: Warnings & scope
    doc.section("9  Warnings, exclusions, and interpretation limits")
    invalid_text = "; ".join(f"{r['run_id']} ({r['notes'].split(';')[0].strip()})" for r in invalid_runs)
    doc.paragraph(
        f"Excluded invalid attempts ({len(invalid_runs)}): {invalid_text}. Preserved in run-register.csv "
        "and excluded from the 30-run accuracy denominator.",
        size=8.4, space_after=5,
    )
    doc.paragraph(
        f"Collection & integrity qualifications: (1) Three S4b post-restart runs left a 44-byte header stub at "
        f"outer.pcap (scored segments are outer-before-restart.pcap and outer-after-restart.pcap). "
        f"(2) {wg_err_notfound}/270 wg-*.error.txt files report 'wg: command not found' (expected in N0/N1 & S5b-post). "
        f"(3) October offline VDI extraction logged 7-Zip 'Headers Error' and 32 journal compression warnings "
        f"(61 undecoded compressed DATA objects).",
        size=8.4, space_after=5,
    )
    doc.paragraph(
        "Windows WireGuard, protected-profile, OpenVPN, and Tailscale evidence was collected after the Linux "
        "report date and is summarized in Section 10. These are descriptive controlled pilots, not additions "
        "to the 30-run Linux score. No Proton VPN run is included. Tailscale's WireGuard-format data packets "
        "do not make its product evidence interchangeable with the native WireGuard service.",
        size=8.4, color=BLUE,
    )

    # ------------------------------------------ Section 10: Windows pilots
    doc.section("10  Windows VPN pilot findings")
    doc.paragraph(
        "The Windows pilots are separate evidence cases and are not included in formal Linux precision/recall. "
        "The paths below are relative to the project root. Their run-notes.md files describe the individual "
        "files, hashes, source methods, and limits in more detail.",
        size=8.2,
    )
    doc.checked_table(
        ["PILOT / VIEW", "PRIMARY ARTIFACTS AND LOCATIONS", "OBSERVATION AND LIMIT"],
        [
            [
                "Windows WireGuard live + post-mortem",
                "results/windows-wireguard-pilot-01/run-notes.md; outer.pcap; outer-wireguard-packets.tsv; offline-artifact-review.json; disk-chain.json",
                "WireGuard for Windows 1.1.1 service and tunnel state; 15 peer packets (1 initiation, 1 response, 13 transport); post-run VDI held binaries, a 63-record log ring, service profile, and EVTX records. Private-key values are not reproduced.",
            ],
            [
                "Windows WireGuard protected profile",
                "results/windows-wireguard-dpapi-pilot-01/wg-winpilot-dpapi-01.conf.dpapi; import-state.json; protected-profile-validation.json",
                "478-byte DPAPI profile, SHA-256 6523a8bc...f3214. Native manager/service imported it, matched the expected public identity, completed a handshake, and returned two pings. Retained bytes remain encrypted; no DPAPI decryption is claimed.",
            ],
            [
                "Windows WireGuard RAM + PCAP",
                "vm-data/windows-wireguard-memory-20261126-011914/windows-vmcore.elf; results/windows-wireguard-memory-20261126-011914/outer.pcap; windows-transport-validation.json",
                f"One session authenticated {wg_positive_authenticated}/{wg_positive_captured} captured packets, with {wg_echo_pairs} matching ICMP request/reply pairs and {wg_keepalives} keepalives. In the largest bounded negative session, {wg_negative_authenticated}/{wg_negative_captured} packets authenticated. These are session results from one pilot, not a recovery rate.",
            ],
            [
                "OpenVPN Connect live + disk + RAM",
                "results/windows-openvpn-pilot-01/run-notes.md; results/windows-openvpn-pilot-01-memory/capture02/; vm-data/windows-openvpn-pilot-01-memory/windows-vmcore.elf",
                f"Connect 3.9.0.5008 / Core 3.11.3 used TLS 1.3 and AES-256-GCM. Read-only memory analysis authenticated {ovpn_authenticated}/{ovpn_outer_packets} captured peer-to-Windows frames; {ovpn_inner_matches} inner ICMP frames matched byte for byte. No reverse-direction peer data frames were captured; nominal cross-host timing was unqualified.",
            ],
            [
                "Tailscale live + post-mortem",
                "results/windows-tailscale-pilot-01/run-notes.md; inner.pcap; outer-hostonly.pcap; offline-windows-artifacts.json; postmortem-verification.json",
                "Tailscale 1.104.7 enrolled and exchanged controlled HTTP/DNS over the direct host-only path. State and three service logs matched stopped-live hashes in the powered-off disk view (8/8 checks). Power-off interrupted normal shutdown; no memory image was acquired.",
            ],
        ],
        [126, 185, 196],
        font_size=7.0,
    )
    doc.subsection("Windows file guide: evidence view, path, and contents")
    doc.checked_table(
        ["EVIDENCE VIEW", "FILE / PROJECT PATH", "CONTENTS AND FINDING"],
        [
            ["Live / WireGuard", "results/windows-wireguard-pilot-01/active-live/manifest.json; client-tunnel-state.json", "Hash/size manifest plus service, tunnel address, route, diagnostic startup/handshake and event state."],
            ["Peer PCAP / WireGuard", "results/windows-wireguard-pilot-01/outer.pcap; outer-wireguard-packets.tsv; peer-capture.log", "Encrypted outer packets, parsed frame/type metadata and capture status; no application payload."],
            ["Post / WireGuard", "results/windows-wireguard-pilot-01/offline-artifact-review.json; offline-windows-artifacts.json; disk-chain.json", "Selected allocated file paths, sizes, hashes and redacted summaries, tied to measured VDI chain."],
            ["Protected profile", "results/windows-wireguard-dpapi-pilot-01/wg-winpilot-dpapi-01.conf.dpapi; import-state.json; protected-profile-validation.json", "478-byte ciphertext, import and hash record, then service identity/handshake/ping validation. File remains encrypted."],
            ["Memory / WireGuard", "vm-data/windows-wireguard-memory-20261126-011914/windows-vmcore.elf; results/windows-wireguard-memory-20261126-011914/memory-observations.json", "ELF64 RAM core plus string offsets/counts. Strings do not identify a process or session."],
            ["Decrypt / WireGuard", "results/windows-wireguard-memory-20261126-011914/outer.pcap; packet-session-inventory.json; windows-transport-validation.json", f"Packet/session locators and bounded AEAD test results: {wg_positive_authenticated}/{wg_positive_captured} packets authenticated in one session; {wg_negative_authenticated}/{wg_negative_captured} in the largest bounded-negative session."],
            ["Live / OpenVPN", "results/windows-openvpn-pilot-01/active-live/state.json; ovpnconnector.log; service-config.json; adapters.json; routes.json", "Service/profile metadata, connected event, TLS/data cipher, TAP adapter and tunnel route; secret profile values omitted."],
            ["Peer / OpenVPN", "results/windows-openvpn-pilot-01/outer.pcap; outer-openvpn-packets.tsv; peer-openvpn-journal.log; peer-witness/events.jsonl", "Encrypted transport sequence, parsed records, authenticated server session events, and separate HTTP/DNS witness."],
            ["Post / OpenVPN", "results/windows-openvpn-pilot-01/offline-windows-artifacts.json; disk-chain.json; post-run-snapshot-chain.json", "Selected allocated NTFS files and hashes; chains identify the source disk and saved post-run snapshot."],
            ["Memory / OpenVPN", "vm-data/windows-openvpn-pilot-01-memory/windows-vmcore.elf; results/windows-openvpn-pilot-01-memory/memory-observations.json", "ELF RAM core and string offsets/counts for connector, profile, endpoint, tunnel, cipher and probe marker."],
            ["Decrypt / OpenVPN", "results/windows-openvpn-pilot-01-memory/capture02/transport-validation.json; transport-content-validation.json; inner.pcap; outer.pcap", f"AES-GCM authentication and outer/inner packet matches; {ovpn_authenticated}/{ovpn_outer_packets} saved peer-to-Windows frames authenticated, with {ovpn_inner_matches} byte-matched inner frames."],
            ["Live / Tailscale", "results/windows-tailscale-pilot-01/installed-live/status.json; active-live/status.json; active-live/service.json; active-live/network.json", "Signed-out and enrolled states, service, adapter/routes/DNS and endpoint across checkpoints."],
            ["State / Tailscale", "results/windows-tailscale-pilot-01/active-live/native-files.json; selected-preferences.json; path-probe*.txt", "File metadata, selected nonsecret preferences and repeated path observations; secret state values withheld."],
            ["Network / Tailscale", "results/windows-tailscale-pilot-01/inner.pcap; outer-hostonly.pcap; hostonly-udp.tsv; peer-capture.sha256", "Inner HTTP/DNS, host-only outer UDP, packet classification and peer capture hash; supports the observed direct path."],
            ["Post / Tailscale", "results/windows-tailscale-pilot-01/offline-windows-artifacts.json; disk-chain.json; postmortem-verification.json", "Allocated NTFS file observations, VDI chain and state/log hash comparisons; 8 checks passed after interrupted power-off."],
        ],
        [88, 212, 207],
        font_size=6.7,
    )
    doc.paragraph(
        "Memory-result interpretation: a successful AEAD tag plus validated inner packet supports the specific "
        "captured session and candidate key. A bounded search with no authenticating key means only that the "
        "search did not recover that session's key in its examined locations. The Tailscale disk view covers "
        "selected allocated files; it is not deleted-file carving. The Windows pilots have no common 30-run "
        "accuracy denominator.",
        size=8.1, color=MUTED,
    )

    # ------------------------------------------ Section 11: Tools and programs
    doc.section("11  Tools and programs used")
    doc.paragraph(
        "Versions are reproduced from the retained run records. ‘Not recorded’ means the evidence bundle did "
        "not establish an exact version. Product clients are listed separately from examiner and acquisition tools.",
        size=8.2,
    )
    doc.checked_table(
        ["TOOL / PROGRAM", "RECORDED VERSION", "ROLE IN THIS STUDY"],
        [
            ["Oracle VM VirtualBox / VBoxManage", "Not recorded", "Baseline restore, VM lifecycle and snapshot/VDI chain management; host-side ELF core acquisition."],
            ["WireGuard for Linux wireguard-tools", "1.0.20210914-1ubuntu4", "Create/test Linux tunnels; collect interface, peer, handshake, counter and route state."],
            ["WireGuard for Windows / Manager", "1.1.1", "Windows service pilot and protected .conf.dpapi import/activation."],
            ["Rosenpass", "0.2.3", "One development pilot of Rosenpass-assisted WireGuard; public identities, process events and endpoint PSK-install checks."],
            ["OpenVPN Connect / OpenVPN Core", "3.9.0.5008 / 3.11.3", "Windows service-mode client; live state, logs, profile and memory pilot."],
            ["OpenVPN server on Ubuntu", "2.6.9-1ubuntu4", "Controlled server peer and HTTP/DNS workload endpoint."],
            ["Tailscale", "1.104.7", "Separate Windows product pilot with an Ubuntu peer."],
            ["TShark", "4.2.2", "Independent PCAP dissection and structural count comparison."],
            ["tcpdump", "Not recorded", "Peer-side outer and inner packet capture."],
            ["wgforensic package", "Research prototype 0.1.0", "cli.py; evidence.py; parsers/linux.py, windows.py, wgconf.py, logs.py, journal.py; pcap.py; wgcrypto.py; model.py; report.py; pdf_layout.py. Reads selected artifacts and reports findings; it does not decrypt tunnel contents."],
            ["Study Python scripts", "Runtime not pinned", "evaluate_linux_formal.py and score_formal_disk_lifecycle.py score saved inputs; audit_formal_pcap_independent.py cross-checks TShark; build_artifact_inventory.py/content_index.py index artifacts."],
            ["Case-specific memory validators", "Python; versions not pinned", "analyze-vbox-wg-memory.py, test_wg_core_decryption.py, validate_wg_decrypted_content.py, verify_windows_pilot_transport.py, and verify_openvpn_memory_transport.py. Fixed run paths/workload assumptions; not general RAM parsers."],
            ["PyCryptodome / OpenSSL EVP", "Versions not recorded", "Independent ChaCha20-Poly1305 and AES-GCM authentication checks for memory-derived candidates."],
            ["Dissect FVE / Dissect NTFS", "4.6 / 3.16", "Read BitLocker metadata and selected allocated Windows files from VDI chains without mounting guest volumes."],
            ["7-Zip", "Not recorded", "Independent check of selected files from a derived Linux ext4 view; extraction limitations retained."],
            ["PowerShell / Robocopy / Get-FileHash / Authenticode", "Windows built-ins", "Windows collection/orchestration, protected-file copy, hashing and signature checks."],
            ["OpenSSH ssh/scp; Ubuntu ip, ss, journalctl, dpkg/APT, wg", "Versions not recorded unless noted per run", "Remote commands and transfers; Linux live state and package/log collection."],
        ],
        [136, 111, 260],
        font_size=7.0,
    )
    doc.subsection("11.1  wgforensic source files and Python tests")
    doc.paragraph(
        "This inventory names each Python source file in the installable wgforensic package and its tests. "
        "Paths are relative to wgforensic/ except the final repository-root test. The package analyzes selected artifacts and produces case reports; "
        "it is not a RAM parser or tunnel decryptor.",
        size=8.0,
    )
    doc.checked_table(
        ["PYTHON FILE", "PURPOSE", "INPUT / SCOPE LIMIT"],
        [
            ["wgforensic/__init__.py", "Package metadata and public version string.", "Version must stay aligned with pyproject.toml."],
            ["wgforensic/__main__.py", "Enables `python -m wgforensic` by dispatching to the CLI.", "Entry point only; contains no parser logic."],
            ["wgforensic/cli.py", "Defines analyze, analyze-windows, and report commands; validates options and calls the selected pipeline.", "The report command validates imported case/context content before export; it does not reacquire evidence."],
            ["wgforensic/evidence.py", "Read-only directory and optional Sleuth Kit filesystem access; metadata, bounded reads, streaming SHA-256.", "Raw/E01 and deleted-entry support depend on optional libraries and have narrower validation coverage."],
            ["wgforensic/model.py", "Case, finding, evidence, peer, and timeline data structures; serialization and evidence/confidence labels.", "Labels organize observations; they do not independently verify them."],
            ["wgforensic/wgcrypto.py", "WireGuard key decoding, X25519 public-key derivation, MAC1 candidate checks, and known-format key redaction.", "MAC1 is not authentication; the pure-Python private-key math is for offline use, not constant-time cryptography."],
            ["wgforensic/redaction.py", "Scans imported JSON strings and sensitive field names for unredacted key/credential material before report generation.", "Conservative recognizers reduce common leaks but cannot prove arbitrary narrative text is secret-free."],
            ["wgforensic/parsers/__init__.py", "Parser-package marker.", "No independent analysis logic."],
            ["wgforensic/parsers/linux.py", "Finds selected Linux package, configuration, service, log, journal, shell-history, and Rosenpass artifacts.", "Known-path and pattern based; targeted-path absence is not proof of historical absence."],
            ["wgforensic/parsers/windows.py", "Reads selected Windows collector records, DPAPI profile metadata, and binary-artifact presence.", "Checks every manifest-listed file size and SHA-256 before parsing; does not decode EVTX, DPAPI, RAM, or the binary log ring."],
            ["wgforensic/parsers/wgconf.py", "Parses wg-quick, NetworkManager, and `wg show all dump` configuration/state; redacts private and preshared keys.", "Recognizes supported fields and formats; unknown configuration syntax may be omitted."],
            ["wgforensic/parsers/logs.py", "Maps selected log records to conservative findings and timestamped events.", "Keyword/pattern driven; a retained log line may be incomplete or ambiguous."],
            ["wgforensic/parsers/journal.py", "Decodes the supported subset of systemd journal objects and fields.", "Not a full journalctl replacement; unsupported compression/object forms may be skipped with warnings."],
            ["wgforensic/pcap.py", "Reads supported classic PCAP/PCAPNG UDP frames and records WireGuard packet shapes, correlations, and locators.", "No tunnel decryption; unsupported link/network features and fixed correlation heuristics limit coverage."],
            ["wgforensic/report.py", "Writes case JSON, timeline CSV, evidence manifest, HTML, and PDF outputs.", "Formatting only; report data is checked for recognizable secrets before writing."],
            ["wgforensic/pdf_layout.py", "Renders dependency-free paginated case PDFs with findings, evidence explanations, and limitations.", "Presentation layer; values come from case JSON and are not independently proved by rendering."],
            ["tests/test_workflow.py", "Synthetic CLI workflow, Windows manifest, redaction, file traversal/size limits, report exports, and PCAP parsing.", "Temporary synthetic cases only; does not validate the real VM evidence or optional raw/E01 image path."],
            ["tests/test_memory_scan.py", "Tiny synthetic ELF parsing and static-key redaction checks.", "Does not test recovery of session keys from a real memory image."],
            ["tests/test_netlab.py", "Local synthetic UDP/DNS responder and controlled workload event serialization.", "Does not exercise a real VPN provider or external network."],
            ["tests/test_rosenpass_pilot.py", "Release-asset selection and PSK acceptance/rotation gates with mocked inputs.", "Does not run the Rosenpass binary or independently validate saved pilot evidence."],
            ["test_formal_peer_workload_ids.py", "Checks unique ID/path naming in the controlled peer workload generator.", "Repository-root, study-specific helper test; not a parser accuracy test."],
        ],
        [155, 190, 162],
        font_size=6.8,
    )
    doc.subsection("11.2  Project Python analysis and acquisition helpers")
    doc.checked_table(
        ["PYTHON FILE", "PURPOSE AND LIMIT"],
        [
            ["scripts/analyze-vbox-wg-memory.py", "Scans the October Linux ELF core for static WireGuard key candidates using known public-key anchors and assumed kernel layouts; one-case validator."],
            ["scripts/test_wg_core_decryption.py", "Tests memory-derived session-key candidates against the October capture with AEAD; hardcoded case inputs, not a general memory parser."],
            ["scripts/validate_wg_decrypted_content.py", "Checks the October decrypted inner packets and synthetic HTTP/DNS workload correspondence."],
            ["scripts/verify_windows_pilot_transport.py", "Authenticates WireGuard frames against the paired Windows memory core and controlled ICMP workload; fixed pilot assumptions."],
            ["scripts/verify_openvpn_memory_transport.py", "Checks recovered AES schedules against the paired OpenVPN capture and cross-checks AES-GCM with OpenSSL; fixed pilot assumptions."],
            ["scripts/evaluate_linux_formal.py", "Creates blind analyzer inputs and scores saved Linux findings against separate evaluator truth; cohort/schema-specific."],
            ["scripts/rescore_linux_network_v2.py", "Recalculates the study's Linux network claim metrics under its frozen scoring rules."],
            ["scripts/score_formal_disk_lifecycle.py", "Scores selected post-snapshot filesystem claims against the lifecycle ground truth."],
            ["scripts/audit_formal_pcap_independent.py", "Independently compares formal PCAP structure/counts with TShark; not payload authentication."],
            ["scripts/validate-pcap.py; scripts/validate_s2_tshark.py", "Cross-check selected parser output or S2 packet counts with TShark; study-specific capture inputs."],
            ["scripts/build_artifact_inventory.py", "Builds a path and hash register from this project's saved run records."],
            ["scripts/build_artifact_content_index.py", "Builds the redacted, descriptive per-file content index used by C-report; summaries require human interpretation."],
            ["scripts/render_complete_artifact_report_pdf.py", "Builds C-report from saved indexes and verification JSON; Windows decryption totals are recalculated from validation records and consistency-checked."],
            ["scripts/render_formal_linux_study_pdf.py", "Renders the study-specific Linux protocol/scoring report from saved metrics and indexes."],
            ["scripts/inspect_vdi.py; scripts/inspect_vdi_chain_metadata.py", "Read VirtualBox VDI geometry, block maps, and parent metadata; format-specific disk inspection."],
            ["scripts/inspect_formal_snapshot_disk.py; scripts/inspect_windows_wireguard_snapshot.py", "Read selected study Linux/Windows artifacts from saved snapshot chains; fixed schemas and targeted paths."],
            ["scripts/materialize_root_lv.py", "Creates a sparse working view for the observed single-PV linear-LVM layout; rejects unsupported layouts."],
            ["scripts/hash_vbox_snapshot_chain.py", "Hashes and records the VDI files referenced by a saved VirtualBox snapshot chain."],
            ["scripts/measure_linux_study_clock_session.py", "Collects repeated host/guest/peer timing samples and records uncertainty for this lab."],
            ["scripts/peer_linux_study_workload.py; scripts/run-ubuntu-netlab.py", "Create controlled synthetic peer traffic, DNS/HTTP witness records, and event logs; stimulus generators, not independent findings."],
            ["scripts/run-rosenpass-netlab.py", "Runs the controlled Rosenpass/WireGuard development pilot and records endpoint events; tied to the lab setup."],
            ["scripts/send_nonwg_udp.py", "Generates the non-WireGuard UDP negative-control stimulus."],
            ["scripts/export-ubuntu-pilot.py", "Creates a redacted Ubuntu triage export and source/export hashes; transformed collection, not a disk image."],
            ["scripts/apply_linux_lifecycle_action.py", "Applies and records the named study lifecycle action on the Linux client."],
            ["scripts/finalize_linux_formal_run.py; scripts/verify_linux_lifecycle.py", "Check run identity, evidence manifests, actions, clocks, and required artifacts for this study's fixed schema."],
            ["scripts/verify_linux_rehearsal.py; scripts/audit_linux_formal_matrix.py", "Validate rehearsal/formal run records and expected state transitions; not general-purpose acquisition validators."],
            ["scripts/prepare-rosenpass.py", "Selects the pinned Rosenpass release asset and records provenance; digest pinning is distinct from signature verification."],
            ["scripts/validate-native-linux.py; scripts/validate_formal_ext4_reader.py", "Check selected native Linux binary/source or ext4 reader outputs for the recorded study environment."],
            ["scripts/validate_s2_disk_clone.py", "Checks the study's S2 derived disk clone and its saved manifest; path/schema specific."],
            ["scripts/preserve_linux_s4b_capture_overwrite.py", "Preserves and revalidates the S4b first PCAP around the VirtualBox restart transition."],
        ],
        [220, 287],
        font_size=6.8,
    )
    doc.paragraph(
        "Integrity handling: analyze-windows now recomputes size and SHA-256 for every file listed in the Windows "
        "collector manifest and stops before parsing if an entry is missing, malformed, or changed. Report "
        "generation rejects recognizable unredacted WireGuard keys, private-key blocks, and credential fields "
        "in both case JSON and report-context.json; the redacted=true flag alone is not accepted as proof. "
        "The Windows packet totals in this report are derived from the saved validation JSON, with consistency "
        "checks against captured/authenticated frame counts. Synthetic test constants remain expected fixture "
        "values; study validators are scoped to their documented case and are not generic VPN analyzers.",
        size=8.0, color=MUTED,
    )

    # ------------------------------------------ Appendix A: Major Evidence Containers
    doc.section("Appendix A  Major evidence containers, hashes, and index files")
    doc.checked_table(
        ["ARTIFACT / CONTAINER", "PATH", "SIZE / INTEGRITY"],
        [
            [
                "Artifact content index",
                "results/complete-artifact-report-20261112/\nartifact-content-index.csv",
                f"{content_idx_path.stat().st_size:,} B | {summary['indexed_artifact_rows']} rows | "
                f"SHA-256: {sha256_file(content_idx_path)[:24]}...",
            ],
            [
                "Artifact path register",
                "results/complete-artifact-report-20261112/\nartifact-paths.csv",
                f"{paths_idx_path.stat().st_size:,} B | {summary['indexed_artifact_rows']} rows | "
                f"SHA-256: {sha256_file(paths_idx_path)[:24]}...",
            ],
            [
                "Oct guest RAM ELF core",
                "vm-data/vmcore-20261030-223841/\nubuntu-vmcore.elf",
                f"{vmcore_manifest['core_size_bytes']:,} B | SHA-256: {vmcore_manifest['core_sha256']}",
            ],
            [
                "Oct offline disk image",
                "vm-data/disk-images/\nubuntu-offline-20261030-155319.vdi",
                f"{oct_vdi_manifest['destination_length_bytes']:,} B | SHA-256: {oct_vdi_manifest['destination_sha256']}",
            ],
            [
                "Oct plain-WG PCAP",
                "vm-data/wg-netlab-20261030-223825/\ntraffic.pcap",
                f"{oct_gt['capture_size']:,} B | SHA-256: {oct_gt['capture_sha256']}",
            ],
            [
                "Rosenpass pilot PCAP",
                "vm-data/wg-rosenpass-20261103-234948/\ntraffic.pcap",
                f"{rosen_gt['capture_size']:,} B | SHA-256: {rosen_gt['capture_sha256']}",
            ],
            [
                "Rosenpass v0.2.3 archive",
                f"GitHub asset ({rosen_prov['asset_name']})",
                f"{rosen_prov['archive_bytes']:,} B | SHA-256: {rosen_prov['archive_sha256']}",
            ],
            [
                "V3 baseline disk chain",
                "results/formal-preflight/v3-disk-chain.json (3 ancestors)",
                "Base VDI 7.74 GB (61a4e7ff...) -> v2 (3ce9baec...) -> v3 (062286cc...)",
            ],
        ],
        [114, 198, 195],
        font_size=7.0,
    )

    # ------------------------------------------ Appendix B: View Breakdown
    doc.section("Appendix B  Index summary by view (2,439 rows in artifact-content-index.csv)")
    view_descriptions = {
        "live": ("Formal client live outputs (45 x 26)", "Runtime netlink, addresses, routes, sockets, journal, stderr"),
        "live-export": ("Formal sanitized guest exports (45 x 6-7)", "Redacted wg0.conf, dpkg status/logs, apt history, timezone"),
        "provenance": ("Run control, capture, VDI chain, VM metadata", "run-manifest, verification, capture, disk-chain, vbox, notes"),
        "peer-witness": ("Peer HTTP/DNS & peer state (wg-peer-*)", "Controlled endpoint truth; excluded from analyzer inputs"),
        "manifest": ("Live & export SHA-256 manifests (45+45+2)", "Source/export hashes, redactions, bundle integrity"),
        "post-snapshot-file": ("Targeted allocated ext4 files (15 x 5)", "wg0.conf, dpkg status/logs, apt history, timezone on disk"),
        "post-snapshot-layer": ("Four-layer VDI chains (15 x 4)", "Base, v2, v3, and post-run differencing VDI files"),
        "clock": ("Client host/guest clock checks (30 x 2)", "10-sample RTT & offset checks (22/30 subsecond qualified)"),
        "october-live": ("Oct pilot live host + 2 netns files", "wf-c-cb2ac5d7 & wf-s-cb2ac5d7 active wg0 checkpoints"),
        "network": ("Formal outer NIC 2 captures (33 segs)", "27 main outer.pcap + 6 S4b before/after restart PCAPs"),
        "evaluator-only": ("Evaluator ground-truth manifests (30)", "Maps truth sources; strictly withheld from analyzer inputs"),
        "lifecycle-action": ("Destructive/reboot action records (15+3)", "S3-S5b action JSONs + 3 S5b apt-purge.log outputs"),
        "rosenpass-pilot": ("Rosenpass v0.2.3 development pilot", "524 KB pubkeys, logs, UDP/9999+WG PCAP, provenance, truth"),
        "capture-stub": ("S4b post-rename PCAP header stubs", "44-byte empty PCAP headers left after restart rename"),
        "memory": ("Oct VirtualBox ELF64 guest RAM core", "4.32 GB core unlocking static & Session 1 ChaCha20 keys"),
        "october-network": ("Oct plain-WG pilot PCAP", "6,760 B capture; Session 1 decrypted via memory core"),
        "october-post": ("Oct post-shutdown dynamic VDI", "19.76 GB offline VDI; 132 extracted files + 54 journals"),
    }
    view_rows = []
    for view_name, count in sorted(summary["views"].items(), key=lambda item: (-item[1], item[0])):
        what, use = view_descriptions.get(view_name, (view_name, "See artifact-content-index.csv"))
        view_rows.append([view_name, str(count), what, use])
    doc.checked_table(
        ["VIEW", "ROWS", "REPRESENTATIVE ARTIFACTS", "PRIMARY FORENSIC ROLE"],
        view_rows,
        [94, 38, 178, 197],
        font_size=7.0,
    )
    doc.paragraph(
        "Full per-file paths, guest paths, SHA-256 hashes, byte sizes, observed summaries, and "
        "interpretations remain in artifact-content-index.csv and artifact-paths.csv. This PDF is "
        "the investigator-oriented explanatory companion to those complete registers.",
        size=8.2, color=MUTED,
    )

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(doc.finish())
    print(f"PDF: {OUT} ({OUT.stat().st_size} bytes, {len(doc.pages)} pages)")


if __name__ == "__main__":
    main()
