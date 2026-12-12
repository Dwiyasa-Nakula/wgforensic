"""Exercise ELF segment parsing and redacted static-key validation."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from wgforensic.wgcrypto import _x25519

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "analyze-vbox-wg-memory.py"
spec = importlib.util.spec_from_file_location("vbox_wg_memory", SCRIPT)
memory = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = memory
spec.loader.exec_module(memory)


def _private(seed: int) -> bytes:
    value = bytearray(bytes((seed + i) % 256 for i in range(32)))
    value[0] &= 248
    value[31] &= 127
    value[31] |= 64
    return bytes(value)


def _elf_core(payload: bytes) -> bytes:
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", header, 16, 4)
    struct.pack_into("<Q", header, 32, 64)
    struct.pack_into("<HH", header, 54, 56, 1)
    load = struct.pack("<IIQQQQQQ", 1, 0, 120, 0, 0x1000,
                       len(payload), len(payload), 0)
    return bytes(header) + load + payload


class MemoryScan(unittest.TestCase):
    def test_validates_adjacent_keys_and_omits_secrets_from_result(self):
        first, second = _private(7), _private(91)
        first_pub = _x25519(first, memory.X25519_BASE)
        second_pub = _x25519(second, memory.X25519_BASE)
        # The second occurrence of client public bytes has no valid adjacent key.
        payload = b"\0" * 32 + first_pub + first + b"\0" * 48 + second_pub + second
        payload += b"\0" * 37 + first_pub + b"\0" * 32
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            core = root / "core.elf"
            core.write_bytes(_elf_core(payload))
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({
                "core_size_bytes": core.stat().st_size,
                "core_sha256": hashlib.sha256(core.read_bytes()).hexdigest()
            }), encoding="utf-8")
            truth = root / "ground-truth.json"
            truth.write_text(json.dumps({
                "client_public_key": base64.b64encode(first_pub).decode(),
                "server_public_key": base64.b64encode(second_pub).decode()
            }), encoding="utf-8")
            result = root / "scan.json"
            self.assertEqual(memory.main([
                "--core", str(core), "--manifest", str(manifest),
                "--ground-truth", str(truth), "--output", str(result)
            ]), 0)
            summary = json.loads(result.read_text(encoding="utf-8"))
            self.assertEqual(summary["static_private_keys_found"], 2)
            self.assertEqual(summary["roles"]["client"]["raw_public_key_hits"], 2)
            self.assertEqual(summary["roles"]["client"]["validated_static_private_key_copies"], 1)
            self.assertEqual(summary["roles"]["server"]["validated_static_private_key_copies"], 1)
            self.assertTrue(summary["manifest_sha256_match"])
            self.assertNotIn(base64.b64encode(first).decode(), result.read_text(encoding="utf-8"))
            self.assertNotIn(base64.b64encode(second).decode(), result.read_text(encoding="utf-8"))

    def test_rejects_truncated_load_segment(self):
        with tempfile.TemporaryDirectory() as temp:
            core = Path(temp) / "bad.elf"
            data = bytearray(_elf_core(b"abcd"))
            struct.pack_into("<Q", data, 64 + 32, 10000)  # p_filesz
            core.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "invalid PT_LOAD"):
                memory.load_ranges(core)
