"""Cross-check the targeted ext4 reader against 7-Zip on a prior LV image."""

from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from inspect_formal_snapshot_disk import Ext4, ROOT


IMAGE = ROOT / "vm-data/analysis-clones/WGCleanENV-S2-02-analysis/root-lv.img"
SEVEN_ZIP = Path(r"C:\Program Files\7-Zip\7z.exe")
OUTPUT = ROOT / "results/formal-disk-analysis-v1/ext4-reader-validation.json"
TARGETS = ("/etc/wireguard/wg0.conf", "/var/lib/dpkg/status",
           "/var/log/dpkg.log", "/var/log/apt/history.log", "/etc/timezone")


class RawImage:
    def __init__(self, path: Path):
        self.path = path
        self.logical_size = path.stat().st_size
        self.stream = path.open("rb")

    def read(self, offset: int, size: int) -> bytes:
        self.stream.seek(offset)
        data = self.stream.read(size)
        if len(data) != size:
            raise ValueError("short LV image read")
        return data

    def close(self) -> None:
        self.stream.close()


def main() -> None:
    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)
    if not IMAGE.is_file() or not SEVEN_ZIP.is_file():
        raise FileNotFoundError("prior LV image or 7-Zip missing")
    image = RawImage(IMAGE)
    try:
        ext4 = Ext4(image, 0, image.logical_size)
        comparisons = []
        for path in TARGETS:
            own = ext4.extract(path)
            if own is None:
                raise ValueError(f"file absent from validation image: {path}")
            external = subprocess.run(
                [str(SEVEN_ZIP), "e", "-so", str(IMAGE), path.lstrip("/")],
                capture_output=True, check=True, timeout=60).stdout
            own_hash = hashlib.sha256(own).hexdigest()
            seven_hash = hashlib.sha256(external).hexdigest()
            comparisons.append({"path": path, "bytes": len(own),
                "reader_sha256": own_hash, "seven_zip_sha256": seven_hash,
                "matches": own_hash == seven_hash and len(own) == len(external)})
        record = {"created_utc": datetime.now(timezone.utc).isoformat(),
                  "source": str(IMAGE), "method": "targeted ext4 reader vs 7-Zip 24.x",
                  "comparisons": comparisons,
                  "all_match": all(c["matches"] for c in comparisons),
                  "limitation": "Checks selected allocated files on one prior derived LV; does not validate deleted-file recovery or every ext4 feature."}
        OUTPUT.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        print(f"Ext4 reader vs 7-Zip: {sum(c['matches'] for c in comparisons)}/{len(comparisons)} files")
        if not record["all_match"]:
            raise SystemExit(1)
    finally:
        image.close()


if __name__ == "__main__":
    main()
