"""Minimal, read-only systemd journal file reader (standard library only).

Implements the on-disk format documented in systemd's
``docs/JOURNAL_FILE_FORMAT.md``: objects are scanned linearly, ENTRY objects
are resolved to their DATA objects (``FIELD=value`` payloads).

Supported: regular and compact (systemd >= 252) files, keyed hashes, XZ
compressed data (stdlib ``lzma``), LZ4 (if the ``lz4`` package is installed)
and ZSTD (if ``zstandard`` is installed). Dirty / truncated files (e.g.
copied from a running system) are read as far as they are consistent.
"""

from __future__ import annotations

import lzma
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator

SIGNATURE = b"LPKSHHRH"

OBJ_DATA = 1
OBJ_ENTRY = 3

INCOMPAT_COMPACT = 1 << 4

OBJ_COMPRESSED_XZ = 1 << 0
OBJ_COMPRESSED_LZ4 = 1 << 1
OBJ_COMPRESSED_ZSTD = 1 << 2


class JournalError(Exception):
    pass


@dataclass
class JournalEntry:
    offset: int
    seqnum: int
    realtime: datetime
    monotonic_us: int
    boot_id: str
    fields: dict[str, str]

    @property
    def message(self) -> str:
        return self.fields.get("MESSAGE", "")


def _decompress(flags: int, payload: bytes) -> bytes | None:
    try:
        if flags & OBJ_COMPRESSED_XZ:
            return lzma.decompress(payload)
        if flags & OBJ_COMPRESSED_LZ4:
            import lz4.block  # type: ignore
            size = struct.unpack_from("<Q", payload, 0)[0]
            return lz4.block.decompress(payload[8:], uncompressed_size=size)
        if flags & OBJ_COMPRESSED_ZSTD:
            import zstandard  # type: ignore
            return zstandard.ZstdDecompressor().decompress(payload, max_output_size=16 * 1024 * 1024)
    except Exception:  # noqa: BLE001 - optional codecs / corrupt data
        return None
    return payload


class JournalFile:
    def __init__(self, data: bytes, name: str = "<journal>"):
        if len(data) < 208 or data[:8] != SIGNATURE:
            raise JournalError(f"{name}: not a systemd journal file")
        self.data = data
        self.name = name
        (self.compat, self.incompat) = struct.unpack_from("<II", data, 8)
        self.state = data[16]
        self.header_size, self.arena_size = struct.unpack_from("<QQ", data, 88)
        self.tail_object_offset = struct.unpack_from("<Q", data, 136)[0]
        self.n_entries = struct.unpack_from("<Q", data, 152)[0]
        self.compact = bool(self.incompat & INCOMPAT_COMPACT)
        self.machine_id = data[40:56].hex()
        self._data_cache: dict[int, tuple[str, str] | None] = {}
        self.skipped_compressed = 0

    @property
    def dirty(self) -> bool:
        # OFFLINE and normally rotated ARCHIVED files are both closed states.
        # ONLINE or unknown states do not establish a cleanly closed file.
        return self.state not in (0, 2)

    def _object_header(self, off: int) -> tuple[int, int, int] | None:
        if off + 16 > len(self.data):
            return None
        otype, flags = self.data[off], self.data[off + 1]
        size = struct.unpack_from("<Q", self.data, off + 8)[0]
        if size < 16 or off + size > len(self.data):
            return None
        return otype, flags, size

    def _read_data(self, off: int) -> tuple[str, str] | None:
        if off in self._data_cache:
            return self._data_cache[off]
        result = None
        hdr = self._object_header(off)
        if hdr and hdr[0] == OBJ_DATA:
            _, flags, size = hdr
            start = off + (72 if self.compact else 64)
            payload = self.data[start:off + size]
            if flags & (OBJ_COMPRESSED_XZ | OBJ_COMPRESSED_LZ4 | OBJ_COMPRESSED_ZSTD):
                dec = _decompress(flags, payload)
                if dec is None:
                    self.skipped_compressed += 1
                payload = dec or b""
            if b"=" in payload:
                k, v = payload.split(b"=", 1)
                result = (k.decode("ascii", "replace"), v.decode("utf-8", "replace"))
        self._data_cache[off] = result
        return result

    def entries(self) -> Iterator[JournalEntry]:
        off = self.header_size
        end = min(len(self.data), self.header_size + self.arena_size) if self.arena_size else len(self.data)
        item_size = 4 if self.compact else 16
        while off + 16 <= end:
            hdr = self._object_header(off)
            if hdr is None:
                break
            otype, _flags, size = hdr
            if otype == OBJ_ENTRY and size >= 64:
                seqnum, realtime, monotonic = struct.unpack_from("<QQQ", self.data, off + 16)
                boot_id = self.data[off + 40:off + 56].hex()
                fields: dict[str, str] = {}
                n_items = (size - 64) // item_size
                for i in range(n_items):
                    ip = off + 64 + i * item_size
                    if self.compact:
                        obj_off = struct.unpack_from("<I", self.data, ip)[0]
                    else:
                        obj_off = struct.unpack_from("<Q", self.data, ip)[0]
                    if obj_off == 0:
                        continue
                    kv = self._read_data(obj_off)
                    if kv and kv[0] not in fields:
                        fields[kv[0]] = kv[1]
                try:
                    ts = datetime.fromtimestamp(realtime / 1_000_000, tz=timezone.utc)
                except (OverflowError, OSError, ValueError):
                    ts = datetime.fromtimestamp(0, tz=timezone.utc)
                yield JournalEntry(off, seqnum, ts, monotonic, boot_id, fields)
            off += (size + 7) & ~7


def iter_journal_entries(data: bytes, name: str = "<journal>") -> Iterator[JournalEntry]:
    yield from JournalFile(data, name).entries()
