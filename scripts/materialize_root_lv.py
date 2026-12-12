"""Create a sparse, read-only-analysis copy of the Ubuntu root LV from a VDI.

Supports only the observed one-PV, one-segment linear LVM2 layout. Refuses
other layouts rather than silently inventing offsets. The source VDI is read
only; the output is a derived working file, not the preserved evidence.
"""

import argparse
import ctypes
import json
import msvcrt
import re
import struct
from pathlib import Path

from inspect_vdi import VDI, partitions


def mark_sparse(file):
    fsctl_set_sparse = 0x000900C4
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.DeviceIoControl.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
    kernel32.DeviceIoControl.restype = ctypes.c_int
    returned = ctypes.c_uint32()
    ok = kernel32.DeviceIoControl(msvcrt.get_osfhandle(file.fileno()),
        fsctl_set_sparse, None, 0, None, 0, ctypes.byref(returned), None)
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())


def geometry(vdi):
    found = [(offset, size) for _, offset, size in partitions(vdi)
             if vdi.read(offset + 512, 8) == b"LABELONE"]
    if len(found) != 1:
        raise ValueError("Expected exactly one LVM2 physical volume")
    pv_offset, pv_size = found[0]
    metadata = vdi.read(pv_offset, 1048576).decode("ascii", "replace")
    if 'contents = "Text Format Volume Group"' not in metadata:
        raise ValueError("No LVM text metadata found")
    if len(re.findall(r"\blogical_volumes\s*\{", metadata)) != 1:
        raise ValueError("Expected one LVM metadata copy in first MiB")
    values = {}
    for key in ("extent_size", "pe_start", "pe_count", "segment_count", "start_extent", "extent_count", "stripe_count"):
        match = re.search(r"\b" + key + r"\s*=\s*(\d+)", metadata)
        if not match:
            raise ValueError(f"Missing LVM field {key}")
        values[key] = int(match.group(1))
    if values["segment_count"] != 1 or values["start_extent"] != 0 or values["stripe_count"] != 1:
        raise ValueError("Unsupported LVM segment layout")
    if not re.search(r'type\s*=\s*"striped"[\s\S]*?stripes\s*=\s*\[\s*"pv0",\s*0\s*\]', metadata):
        raise ValueError("Expected a single linear segment on pv0 at extent 0")
    extent_bytes = values["extent_size"] * 512
    lv_size = values["extent_count"] * extent_bytes
    start = pv_offset + values["pe_start"] * 512
    if values["extent_count"] > values["pe_count"] or start + lv_size > pv_offset + pv_size:
        raise ValueError("LV extents exceed physical volume")
    if start % vdi.block_size or lv_size % vdi.block_size:
        raise ValueError("LV is not aligned to VDI blocks")
    if vdi.read(start + 1080, 2) != b"\x53\xef":
        raise ValueError("LV does not contain an ext filesystem superblock")
    return start, lv_size, values


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("vdi", type=Path, help="Verified offline VDI copy")
    parser.add_argument("output", type=Path, help="New sparse root LV image")
    args = parser.parse_args()
    vdi = VDI(args.vdi)
    try:
        start, lv_size, values = geometry(vdi)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        copied_blocks = 0
        with args.output.open("xb+") as output:
            mark_sparse(output)
            first_block = start // vdi.block_size
            for logical_block in range(lv_size // vdi.block_size):
                mapped = struct.unpack_from("<I", vdi.block_map, (first_block + logical_block) * 4)[0]
                if mapped >= 0xFFFFFFFE:
                    continue
                data = vdi.read(start + logical_block * vdi.block_size, vdi.block_size)
                output.seek(logical_block * vdi.block_size)
                output.write(data)
                copied_blocks += 1
            # Extending a sparse NTFS file with Python's truncate() allocates
            # every intervening range. A final one-byte write preserves holes.
            output.seek(lv_size - 1)
            output.write(vdi.read(start + lv_size - 1, 1))
            output.flush()
        manifest = {
            "derived_from_vdi": str(args.vdi.resolve()),
            "derived_file": str(args.output.resolve()),
            "source_vdi_logical_offset": start,
            "root_lv_logical_size_bytes": lv_size,
            "allocated_blocks_written": copied_blocks,
            "block_size_bytes": vdi.block_size,
            "lvm_metadata_fields": values,
            "note": "Derived sparse LV view, not original evidence; preserve and hash source VDI separately.",
        }
        manifest_path = args.output.with_suffix(args.output.suffix + ".manifest.json")
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(f"Root LV working image: {args.output}")
        print(f"Manifest: {manifest_path}")
    finally:
        vdi.close()


if __name__ == "__main__":
    main()
