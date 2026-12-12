#!/usr/bin/env python3
"""Read VDI header and block map metadata without mounting or changing the image."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import uuid
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def inspect(path: Path) -> dict:
    with path.open("rb") as stream:
        header = stream.read(512)
        if len(header) != 512 or struct.unpack_from("<I", header, 0x40)[0] != 0xBEDA107F:
            raise ValueError(f"Invalid VDI signature or short header: {path}")
        version = struct.unpack_from("<I", header, 0x44)[0]
        if version >> 16 != 1:
            raise ValueError(f"Unsupported VDI header version: {version:#x}")
        image_type = struct.unpack_from("<I", header, 0x4C)[0]
        map_offset = struct.unpack_from("<I", header, 0x154)[0]
        data_offset = struct.unpack_from("<I", header, 0x158)[0]
        disk_bytes = struct.unpack_from("<Q", header, 0x170)[0]
        block_bytes = struct.unpack_from("<I", header, 0x178)[0]
        block_extra = struct.unpack_from("<I", header, 0x17C)[0]
        block_count, allocated_count = struct.unpack_from("<II", header, 0x180)
        if not (512 <= map_offset < data_offset <= path.stat().st_size):
            raise ValueError(f"Invalid VDI map/data offsets: {path}")
        if not (block_bytes and block_count and block_count <= 10000000):
            raise ValueError(f"Invalid VDI block geometry: {path}")
        if map_offset + block_count * 4 > data_offset:
            raise ValueError(f"Block map overlaps image data: {path}")
        stream.seek(map_offset)
        block_map = stream.read(block_count * 4)
        if len(block_map) != block_count * 4:
            raise ValueError(f"Short VDI block map: {path}")
    free_count = zero_count = mapped_count = 0
    for (pointer,) in struct.iter_unpack("<I", block_map):
        if pointer == 0xFFFFFFFF:
            free_count += 1
        elif pointer == 0xFFFFFFFE:
            zero_count += 1
        else:
            mapped_count += 1
            if pointer >= allocated_count:
                raise ValueError(f"VDI map points outside allocated data: {path}")
    if mapped_count != allocated_count:
        raise ValueError(f"VDI allocated count disagrees with block map: {path}")
    def header_uuid(offset: int) -> str:
        return str(uuid.UUID(bytes_le=header[offset : offset + 16]))

    result = {
        "path": str(path.resolve()),
        "file_bytes": path.stat().st_size,
        "sha256": sha256(path),
        "vdi_version": f"{version >> 16}.{version & 0xFFFF}",
        "image_type": image_type,
        "image_uuid": header_uuid(0x188),
        "image_modify_uuid": header_uuid(0x198),
        "parent_image_uuid": header_uuid(0x1A8),
        "parent_modify_uuid": header_uuid(0x1B8),
        "logical_disk_bytes": disk_bytes,
        "block_bytes": block_bytes,
        "block_extra_bytes": block_extra,
        "block_count": block_count,
        "allocated_count": allocated_count,
        "map_free_count": free_count,
        "map_zero_count": zero_count,
        "map_allocated_count": mapped_count,
        "data_offset": data_offset,
        "empty_differencing_image": (
            image_type == 4
            and allocated_count == 0
            and free_count == block_count
            and path.stat().st_size == data_offset
        ),
    }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vdi", type=Path, nargs="+")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    results = [inspect(path) for path in args.vdi]
    encoded = json.dumps(results, indent=2) + "\n"
    if args.output:
        if args.output.exists():
            parser.error(f"Refusing to overwrite {args.output}")
        args.output.write_text(encoded, encoding="utf-8")
        print(f"VDI metadata: {args.output}")
    else:
        print(encoded, end="")


if __name__ == "__main__":
    main()
