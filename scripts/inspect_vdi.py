"""Read-only structural probe of the acquired VirtualBox VDI.

This probe deliberately reports only container/partition/LVM geometry. It does
not mount the guest or export private configuration data.
"""

import argparse
import struct
from pathlib import Path


class VDI:
    def __init__(self, path: Path):
        self.file = path.open("rb")
        header = self.file.read(512)
        if struct.unpack_from("<I", header, 0x40)[0] != 0xBEDA107F:
            raise ValueError("Not a VDI container")
        if struct.unpack_from("<I", header, 0x4C)[0] != 1:
            raise ValueError("Only dynamic base VDI images are supported")
        map_offset, self.data_offset = struct.unpack_from("<II", header, 0x154)
        self.logical_size = struct.unpack_from("<Q", header, 0x170)[0]
        self.block_size = struct.unpack_from("<I", header, 0x178)[0]
        self.block_count, self.allocated_count = struct.unpack_from("<II", header, 0x180)
        self.block_extra = struct.unpack_from("<I", header, 0x17C)[0]
        if self.block_size != 1048576 or self.block_extra:
            raise ValueError("Unexpected VDI block geometry")
        self.file.seek(map_offset)
        self.block_map = self.file.read(self.block_count * 4)
        if len(self.block_map) != self.block_count * 4:
            raise ValueError("Truncated VDI block map")

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.logical_size:
            raise ValueError("Read outside VDI logical disk")
        output = bytearray()
        while size:
            index, within = divmod(offset, self.block_size)
            count = min(size, self.block_size - within)
            mapped = struct.unpack_from("<I", self.block_map, index * 4)[0]
            if mapped >= 0xFFFFFFFE:
                output.extend(bytes(count))
            else:
                self.file.seek(self.data_offset + mapped * self.block_size + within)
                data = self.file.read(count)
                if len(data) != count:
                    raise ValueError("Truncated allocated VDI block")
                output.extend(data)
            offset += count
            size -= count
        return bytes(output)

    def close(self):
        self.file.close()


def partitions(vdi: VDI):
    if vdi.read(512, 8) != b"EFI PART":
        raise ValueError("Expected GPT")
    header = vdi.read(512, 92)
    entries_lba = struct.unpack_from("<Q", header, 72)[0]
    count, entry_size = struct.unpack_from("<II", header, 80)
    if entry_size < 128 or count > 256:
        raise ValueError("Unsupported GPT entry table")
    for index in range(count):
        entry = vdi.read(entries_lba * 512 + index * entry_size, entry_size)
        if entry[:16] == bytes(16):
            continue
        first, last = struct.unpack_from("<QQ", entry, 32)
        yield index + 1, first * 512, (last - first + 1) * 512


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("vdi", type=Path)
    args = parser.parse_args()
    vdi = VDI(args.vdi)
    try:
        print(f"Logical disk bytes: {vdi.logical_size}")
        print(f"VDI blocks: {vdi.block_count}; allocated: {vdi.allocated_count}")
        for index, offset, size in partitions(vdi):
            start = vdi.read(offset, min(size, 1048576))
            kind = "LVM2 PV" if start[512:520] == b"LABELONE" else "ext filesystem" if start[1080:1082] == b"\x53\xef" else "unknown"
            print(f"Partition {index}: offset={offset}, size={size}, kind={kind}")
            if kind == "LVM2 PV":
                marker = b'contents = "Text Format Volume Group"'
                found = start.find(marker)
                print(f"  LVM text metadata marker at PV offset {found}")
                if found >= 0:
                    area = start[max(0, found - 8192):found + 65536]
                    text = area.decode("ascii", errors="replace")
                    for line in text.splitlines():
                        if any(key in line for key in ("extent_size", "pe_start", "pe_count", "start_extent", "extent_count", "stripes", "segment_count")):
                            print("  " + line.strip())
    finally:
        vdi.close()


if __name__ == "__main__":
    main()
