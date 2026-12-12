"""Independent, synthetic checks for the research prototype's core claims."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from wgforensic.cli import main
from wgforensic.evidence import DirectoryFS
from wgforensic.parsers.wgconf import parse_wg_conf
from wgforensic.pcap import CaptureError, iter_udp
from wgforensic.model import Case, Finding, TimelineEvent
from wgforensic.parsers.logs import LogRecord, ingest_records
from wgforensic.parsers.journal import JournalFile
from wgforensic.wgcrypto import compute_mac1, public_from_private
from datetime import datetime, timedelta, timezone, tzinfo


def _message(kind: int, sender: int = 0, receiver: int = 0, receiver_public: bytes | None = None) -> bytes:
    lengths = {1: 148, 2: 92, 4: 48}
    msg = bytearray(lengths[kind])
    msg[0] = kind
    msg[4:8] = sender.to_bytes(4, "little") if kind != 4 else receiver.to_bytes(4, "little")
    if kind == 2:
        msg[8:12] = receiver.to_bytes(4, "little")
    if receiver_public is not None:
        offset = 116 if kind == 1 else 60
        msg[offset:offset + 16] = compute_mac1(receiver_public, bytes(msg[:offset]))
    return bytes(msg)


def _frame(src: bytes, dst: bytes, payload: bytes, sport: int = 51000, dport: int = 51820) -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = (b"\x45\x00" + struct.pack("!H", 20 + len(udp)) + b"\x00\x00\x00\x00"
          + b"\x40\x11\x00\x00" + src + dst)
    return b"\x00" * 12 + b"\x08\x00" + ip + udp


def _capture(path: Path, frames: list[bytes]) -> None:
    with path.open("wb") as fh:
        fh.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            fh.write(struct.pack("<IIII", 1_700_000_000 + i, 0, len(frame), len(frame)))
            fh.write(frame)


def _pcapng(path: Path, frame: bytes) -> None:
    def block(kind: int, body: bytes) -> bytes:
        length = 12 + len(body)
        assert length % 4 == 0
        return struct.pack("<II", kind, length) + body + struct.pack("<I", length)

    padded = frame + b"\x00" * ((-len(frame)) % 4)
    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack("<HHI", 1, 0, 65535))
    epb = block(6, struct.pack("<IIIII", 0, 0, 1_700_000_000, len(frame), len(frame)) + padded)
    path.write_bytes(shb + idb + epb)


class CoreWorkflow(unittest.TestCase):
    def test_archived_journal_is_not_classified_as_dirty(self):
        for state, dirty in ((0, False), (1, True), (2, False), (3, True)):
            with self.subTest(state=state):
                header = bytearray(208)
                header[:8] = b'LPKSHHRH'
                header[16] = state
                self.assertEqual(JournalFile(bytes(header)).dirty, dirty)

    @unittest.skipUnless(os.name == 'nt', 'Windows extended-path regression')
    def test_directory_reads_long_windows_evidence_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            extended = Path('\\\\?\\' + os.path.abspath(tmp))
            relative = '/var/log/journal/' + 'a' * 60 + '/' + 'b' * 60 + '/' + 'c' * 90 + '.journal'
            target = extended / relative.lstrip('/')
            try:
                target.parent.mkdir(parents=True)
                target.write_bytes(b'long-path-evidence')
                fs = DirectoryFS(tmp)
                self.assertEqual(fs.read_bytes(relative), b'long-path-evidence')
                self.assertEqual(fs.stat(relative).size, 18)
                self.assertEqual([m.path for m in fs.glob('/var/log/journal/*/*/*.journal')], [relative])
            finally:
                shutil.rmtree(extended)

    def test_windows_bundle_reports_services_addresses_and_encrypted_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'windows'
            (root / 'configurations').mkdir(parents=True)
            (root / 'configurations' / 'lab.conf.dpapi').write_bytes(b'encrypted-placeholder')
            (root / 'services.json').write_text(json.dumps([{
                'Name': 'WireGuardTunnel$lab', 'State': 'Running', 'StartMode': 'Auto'}]), encoding='utf-8')
            (root / 'interface-addresses.json').write_text(json.dumps([
                {'InterfaceAlias': 'Ethernet', 'IPAddress': '192.168.1.22'},
                {'InterfaceAlias': 'WireGuard Tunnel: lab', 'IPAddress': '10.239.0.1'}]), encoding='utf-8')
            listed_files = []
            for path in sorted(p for p in root.rglob('*') if p.is_file()):
                content = path.read_bytes()
                listed_files.append({
                    'path': path.relative_to(root).as_posix(),
                    'size': len(content),
                    'sha256': hashlib.sha256(content).hexdigest(),
                })
            (root / 'manifest.json').write_text(json.dumps({
                'completed_utc': '2026-10-27T00:00:00Z',
                'memory_status': 'not_requested',
                'files': listed_files,
            }), encoding='utf-8')
            output = base / 'report'
            self.assertEqual(main(['analyze-windows', '--root', str(root), '--output', str(output)]), 0)
            case = json.loads((output / 'case.json').read_text(encoding='utf-8'))
            self.assertEqual(case['os_profile'], 'windows')
            self.assertTrue(any(f['level'] == 'activation' for f in case['findings']))
            self.assertTrue(any(f['category'] == 'windows-config' and f['data']['encrypted'] for f in case['findings']))
            self.assertTrue(any('192.168.1.22' in f['title'] for f in case['findings']))
            self.assertTrue(any('10.239.0.1' in f['title'] for f in case['findings']))

    def test_finding_serializes_evidence_timezone_without_deepcopy(self):
        class EvidenceTimezone(tzinfo):
            def utcoffset(self, dt):
                return timedelta(hours=-4)

            def dst(self, dt):
                return timedelta(0)

            def tzname(self, dt):
                return "evidence"

            def __deepcopy__(self, memo):
                raise TypeError("file-backed timezone cannot be deep-copied")

        when = datetime(2026, 10, 26, 12, 0, tzinfo=EvidenceTimezone())
        finding = Finding("log", "event", "context", "confirmed", "/var/log/test", "test", timestamp=when)
        event = TimelineEvent(when, "event", "event", "/var/log/test", "confirmed")
        self.assertEqual(finding.to_dict()["timestamp"], "2026-10-26T16:00:00Z")
        self.assertEqual(event.to_dict()["timestamp"], "2026-10-26T16:00:00Z")

    def test_generic_shutdown_log_is_not_wireguard_activation(self):
        case = Case("generic-log", "test", datetime.now(timezone.utc), "test")
        records = [LogRecord(datetime.now(timezone.utc), "Service not used for 60 seconds. Shutting down..",
                             "/var/log/journal/system.journal", identifier="unrelated-service")]
        ingest_records(case, records, "journal")
        self.assertEqual(case.findings, [])

    def test_rfc7748_x25519_public_key_vector(self):
        private = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        expected = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        self.assertEqual(public_from_private(base64.b64encode(private).decode()), base64.b64encode(expected).decode())

    def test_sanitized_config_can_retain_public_identity(self):
        public = base64.b64encode(bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")).decode()
        parsed = parse_wg_conf(f"[Interface]\nPublicKey = {public}\n")
        self.assertEqual(parsed.public_key, public)
        self.assertIsNone(parsed.private_key)

    def test_end_to_end_observations_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, output = base / "evidence", base / "reports"
            conf_file = root / "etc" / "wireguard" / "wg0.conf"
            conf_file.parent.mkdir(parents=True)
            local_private = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            remote_private = bytes(range(1, 33))
            remote_public = public_from_private(base64.b64encode(remote_private).decode())
            local_public = public_from_private(base64.b64encode(local_private).decode())
            secret = base64.b64encode(local_private).decode()
            psk = base64.b64encode(b"p" * 32).decode()
            conf_file.write_text("[Interface]\nPrivateKey = " + secret + "\nPostUp = echo HOOK_SECRET\n"
                                 "[Peer]\nPublicKey = " + remote_public + "\nPresharedKey = " + psk +
                                 "\nEndpoint = 10.0.0.2:51820\n", encoding="utf-8")
            journal = root / "var" / "log" / "syslog"
            journal.parent.mkdir(parents=True)
            journal.write_text("Nov 14 22:13:20 host wg-quick[1]: [#] ip link add wg0 type wireguard\n"
                               + "Nov 14 22:13:21 host wg-quick[1]: wg-quick: PrivateKey = " + secret + "\n",
                               encoding="utf-8")
            src, dst = bytes((10, 0, 0, 1)), bytes((10, 0, 0, 2))
            initiation = _message(1, sender=11, receiver_public=base64.b64decode(remote_public))
            response = _message(2, sender=22, receiver=11, receiver_public=base64.b64decode(local_public))
            transport = _message(4, receiver=22)
            unrelated = _message(4, receiver=123456)
            frames = [_frame(src, dst, initiation), _frame(dst, src, response, 51820, 51000),
                      _frame(src, dst, transport), _frame(src, dst, unrelated)]
            capture = base / "traffic.pcap"
            _capture(capture, frames)
            self.assertEqual(main(["analyze", "--root", str(root), "--pcap", str(capture),
                                   "--tz", "UTC", "--output", str(output)]), 0)
            data = json.loads((output / "case.json").read_text(encoding="utf-8"))
            self.assertTrue(any(f["level"] == "configuration" for f in data["findings"]))
            initiations = [f for f in data["findings"] if f["title"].startswith("WireGuard handshake initiation observed")]
            self.assertEqual(len(initiations), 1)
            self.assertIn("outer 10.0.0.1:51000 -> 10.0.0.2:51820", initiations[0]["title"])
            self.assertEqual(initiations[0]["data"]["source_ip"], "10.0.0.1")
            self.assertEqual(initiations[0]["data"]["candidate_receiver_public_key"], remote_public)
            self.assertEqual(len(data["correlations"]), 1)
            self.assertFalse(data["correlations"][0]["authentication_proven"])
            traffic = [f for f in data["findings"] if f["title"].startswith("WireGuard transport packets observed")]
            self.assertEqual(len(traffic), 1)
            self.assertEqual(traffic[0]["data"]["count"], 1)
            self.assertTrue(any("transport-shaped" in w for w in data["warnings"]))
            self.assertFalse(any("completed" in f["title"].lower() for f in data["findings"]))
            for suffix in ("case.json", "report.html", "report.pdf"):
                blob = (output / suffix).read_bytes()
                self.assertNotIn(secret.encode(), blob)
                self.assertNotIn(psk.encode(), blob)
                self.assertNotIn(b"HOOK_SECRET", blob)
            self.assertTrue((output / "report.pdf").read_bytes().startswith(b"%PDF-1.4"))
            if shutil.which("pdfinfo") and shutil.which("pdftotext"):
                check = subprocess.run(["pdfinfo", str(output / "report.pdf")], capture_output=True, text=True)
                self.assertEqual(check.returncode, 0, check.stderr)
                extracted = subprocess.run(["pdftotext", "-layout", str(output / "report.pdf"), "-"],
                                           capture_output=True, text=True)
                self.assertEqual(extracted.returncode, 0, extracted.stderr)
                self.assertIn("WireGuard handshake initiation observed", extracted.stdout)
                self.assertIn("What the evidence files mean", extracted.stdout)
                self.assertIn("Packet-observed source and destination IPs", extracted.stdout)
                self.assertIn("Why an investigator uses it".upper(), extracted.stdout)
                self.assertNotIn(secret, extracted.stdout)
            saved_case = (output / "case.json").read_bytes()
            (output / "report-context.json").write_text(json.dumps({
                "case_id": "case-001",
                "scope": "Manually reviewed context for the PDF.",
                "related_artifacts": [{
                    "file": "live snapshot",
                    "value": "Shows a peer state at collection.",
                    "limit": "It is a point-in-time observation."
                }]
            }), encoding="utf-8")
            self.assertEqual(main(["report", "--case", str(output), "--pdf-only"]), 0)
            self.assertEqual((output / "case.json").read_bytes(), saved_case)
            if shutil.which("pdftotext"):
                rendered = subprocess.run(["pdftotext", str(output / "report.pdf"), "-"],
                                          capture_output=True, text=True)
                self.assertEqual(rendered.returncode, 0, rendered.stderr)
                self.assertIn("Manually reviewed context for the PDF.", rendered.stdout)
                self.assertIn("live snapshot", rendered.stdout)
            self.assertEqual(main(["report", "--case", str(output)]), 0)

    def test_pcapng_packet_and_invalid_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = bytes((10, 0, 0, 1)), bytes((10, 0, 0, 2))
            path = Path(tmp) / "test.pcapng"
            _pcapng(path, _frame(src, dst, _message(1, sender=7)))
            packets = list(iter_udp(str(path)))
            self.assertEqual(len(packets), 1)
            self.assertEqual((packets[0].source, packets[0].destination), ("10.0.0.1", "10.0.0.2"))
            path.write_bytes(b"broken")
            with self.assertRaises(CaptureError):
                list(iter_udp(str(path)))

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks unsupported")
    def test_extracted_directory_rejects_external_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            secret = Path(tmp) / "outside.txt"
            secret.write_text("outside", encoding="utf-8")
            target = root / "escape"
            try:
                target.symlink_to(secret)
            except OSError:
                self.skipTest("symlink creation requires privileges")
            fs = DirectoryFS(str(root))
            self.assertIsNotNone(fs.stat("/escape"))  # The link itself may be inventoried.
            with self.assertRaises(ValueError):
                fs.read_bytes("/escape")

    def test_extracted_directory_rejects_parent_traversal_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            target = root / "data.txt"
            target.write_bytes(b"123456")
            fs = DirectoryFS(str(root))
            with self.assertRaises(ValueError):
                fs.read_bytes("/../outside.txt")
            with self.assertRaises(ValueError):
                fs.read_bytes("/data.txt", max_size=5)

    def test_vm_export_redacts_config_before_analysis(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "vm"
            config = source / "etc" / "wireguard" / "wg0.conf"
            config.parent.mkdir(parents=True)
            secret = base64.b64encode(b"s" * 32).decode()
            psk = base64.b64encode(b"p" * 32).decode()
            peer = base64.b64encode(b"q" * 32).decode()
            config.write_text(f"[Interface]\nPrivateKey = {secret}\nPostUp = echo HOOK_SECRET\n"
                              f"[Peer]\nPublicKey = {peer}\nPresharedKey = {psk}\n", encoding="utf-8")
            export = base / "pilot"
            script = Path(__file__).resolve().parents[2] / "scripts" / "export-ubuntu-pilot.py"
            result = subprocess.run([sys.executable, str(script), str(export), "--source", str(source)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            copied = (export / "evidence" / "etc" / "wireguard" / "wg0.conf").read_text(encoding="utf-8")
            self.assertNotIn(secret, copied)
            self.assertNotIn(psk, copied)
            self.assertNotIn("HOOK_SECRET", copied)
            self.assertIn("PresharedKey = <REDACTED>", copied)
            manifest = json.loads((export / "export-manifest.json").read_text(encoding="utf-8"))
            self.assertNotEqual(manifest["files"][0]["source_sha256"], manifest["files"][0]["export_sha256"])
            report = base / "report"
            self.assertEqual(main(["analyze", "--root", str(export / "evidence"), "--output", str(report)]), 0)
            case = json.loads((report / "case.json").read_text(encoding="utf-8"))
            self.assertTrue(any(f["level"] == "configuration" for f in case["findings"]))


if __name__ == "__main__":
    unittest.main()
