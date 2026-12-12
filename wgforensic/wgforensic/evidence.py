"""Read-only evidence access.

Two back-ends expose the same minimal interface using POSIX-style paths
relative to the evidence root (``/etc/wireguard/wg0.conf``):

* :class:`DirectoryFS` - a mounted image or an extracted directory tree.
* :class:`TskFS`       - a raw / E01 disk image opened with The Sleuth Kit
                         (``pytsk3``, optional ``pyewf``). Also exposes
                         deleted directory entries.

Nothing is ever written to the evidence.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import stat as stat_mod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator

MAX_READ = 64 * 1024 * 1024  # never read more than 64 MiB of a single file


@dataclass
class FileMeta:
    path: str
    size: int
    mtime: datetime | None
    atime: datetime | None
    ctime: datetime | None       # inode change (Linux) / metadata change
    crtime: datetime | None      # birth/creation time when available
    is_dir: bool = False
    is_symlink: bool = False
    link_target: str | None = None
    deleted: bool = False
    inode: int | None = None

    def times(self) -> dict[str, str | None]:
        def f(t):
            return t.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if t else None
        return {"mtime": f(self.mtime), "atime": f(self.atime), "ctime": f(self.ctime), "crtime": f(self.crtime)}


def _ts(v: float | int | None) -> datetime | None:
    if not v:
        return None
    try:
        return datetime.fromtimestamp(v, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def sha256_file(path: str, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EvidenceFS:
    name = "abstract"
    case_insensitive = False

    def listdir(self, path: str, include_deleted: bool = False) -> list[FileMeta]:
        raise NotImplementedError

    def stat(self, path: str) -> FileMeta | None:
        raise NotImplementedError

    def read_bytes(self, path: str, max_size: int = MAX_READ) -> bytes:
        raise NotImplementedError

    def hash_file(self, path: str, chunk_size: int = 1024 * 1024) -> str:
        """Hash a file without loading the whole evidence object into memory."""
        raise NotImplementedError

    # -- generic helpers built on the primitives ---------------------------
    def exists(self, path: str) -> bool:
        return self.stat(path) is not None

    def read_text(self, path: str, max_size: int = MAX_READ) -> str:
        return self.read_bytes(path, max_size).decode("utf-8", errors="replace")

    def resolve_ci(self, path: str) -> str | None:
        """Resolve a path case-insensitively (needed for NTFS evidence)."""
        if self.stat(path) is not None:
            return path
        parts = [p for p in path.strip("/").split("/") if p]
        cur = ""
        for part in parts:
            try:
                entries = self.listdir(cur or "/")
            except (OSError, IOError):
                return None
            match = next((e for e in entries if os.path.basename(e.path).lower() == part.lower()), None)
            if match is None:
                return None
            cur = match.path
        return cur or "/"

    def glob(self, pattern: str, include_deleted: bool = False) -> list[FileMeta]:
        """Glob with ``*``/``?`` per path component, case-insensitive on NTFS-like evidence."""
        parts = [p for p in pattern.strip("/").split("/") if p]
        results: list[FileMeta] = []

        def rec(base: str, idx: int):
            if idx == len(parts):
                st = self.stat(base)
                if st:
                    results.append(st)
                return
            part = parts[idx]
            if not any(c in part for c in "*?["):
                try:
                    entries = self.listdir(base or "/", include_deleted=include_deleted and idx == len(parts) - 1)
                except (OSError, IOError):
                    return
                for e in entries:
                    nm = os.path.basename(e.path)
                    if nm == part or (self.case_insensitive and nm.lower() == part.lower()):
                        if idx == len(parts) - 1:
                            results.append(e)
                        else:
                            rec(e.path, idx + 1)
                return
            try:
                entries = self.listdir(base or "/", include_deleted=include_deleted and idx == len(parts) - 1)
            except (OSError, IOError):
                return
            for e in entries:
                nm = os.path.basename(e.path)
                ok = fnmatch.fnmatchcase(nm.lower(), part.lower()) if self.case_insensitive else fnmatch.fnmatchcase(nm, part)
                if not ok:
                    continue
                if idx == len(parts) - 1:
                    results.append(e)
                elif e.is_dir:
                    rec(e.path, idx + 1)

        rec("", 0)
        return results

    def walk(self, top: str, max_depth: int = 4, max_entries: int = 20000) -> Iterator[FileMeta]:
        count = 0
        stack = [(top, 0)]
        while stack:
            path, depth = stack.pop()
            try:
                entries = self.listdir(path)
            except (OSError, IOError):
                continue
            for e in entries:
                count += 1
                if count > max_entries:
                    return
                yield e
                if e.is_dir and not e.is_symlink and depth < max_depth:
                    stack.append((e.path, depth + 1))

    def close(self) -> None:
        pass


class DirectoryFS(EvidenceFS):
    name = "directory"

    def __init__(self, root: str):
        self.root = os.path.realpath(os.path.abspath(root))
        # Extracted journal filenames can exceed MAX_PATH in a deep case folder.
        # Use extended Windows paths so lstat does not silently omit those files.
        if os.name == "nt" and not self.root.startswith("\\\\?\\"):
            self.root = ("\\\\?\\UNC\\" + self.root[2:] if self.root.startswith("\\\\")
                         else "\\\\?\\" + self.root)
        self.real_root = self.root
        self.case_insensitive = os.name == "nt"

    def _within_root(self, path: str) -> bool:
        try:
            return os.path.normcase(os.path.commonpath((self.real_root, path))) == os.path.normcase(self.real_root)
        except ValueError:
            return False

    def _real(self, path: str, follow_links: bool = False) -> str:
        rel = path.strip("/").replace("/", os.sep)
        real = os.path.normpath(os.path.join(self.root, rel))
        if not self._within_root(real):
            raise ValueError(f"path escapes evidence root: {path}")
        if real != self.root and not self._within_root(os.path.realpath(os.path.dirname(real))):
            raise ValueError(f"parent symlink escapes evidence root: {path}")
        if follow_links:
            resolved = os.path.realpath(real)
            if not self._within_root(resolved):
                raise ValueError(f"symlink escapes evidence root: {path}")
            return resolved
        return real

    def _meta(self, path: str, real: str) -> FileMeta | None:
        try:
            st = os.lstat(real)
        except OSError:
            return None
        is_link = stat_mod.S_ISLNK(st.st_mode)
        target = None
        if is_link:
            try:
                target = os.readlink(real)
            except OSError:
                target = None
        birth = getattr(st, "st_birthtime", None)
        return FileMeta(
            path="/" + path.strip("/") if path.strip("/") else "/",
            size=st.st_size,
            mtime=_ts(st.st_mtime),
            atime=_ts(st.st_atime),
            ctime=None if os.name == "nt" else _ts(st.st_ctime),
            crtime=_ts(birth) if birth else (_ts(st.st_ctime) if os.name == "nt" else None),
            is_dir=stat_mod.S_ISDIR(st.st_mode),
            is_symlink=is_link,
            link_target=target,
            inode=st.st_ino or None,
        )

    def stat(self, path: str) -> FileMeta | None:
        return self._meta(path, self._real(path))

    def listdir(self, path: str, include_deleted: bool = False) -> list[FileMeta]:
        real = self._real(path, follow_links=True)
        out = []
        for nm in sorted(os.listdir(real)):
            p = (path.rstrip("/") + "/" + nm) if path.strip("/") else "/" + nm
            m = self._meta(p, os.path.join(real, nm))
            if m:
                out.append(m)
        return out

    def read_bytes(self, path: str, max_size: int = MAX_READ) -> bytes:
        real = self._real(path, follow_links=True)
        if os.path.getsize(real) > max_size:
            raise ValueError(f"evidence file exceeds {max_size} byte read limit: {path}")
        with open(real, "rb") as fh:
            return fh.read(max_size)

    def hash_file(self, path: str, chunk_size: int = 1024 * 1024) -> str:
        digest = hashlib.sha256()
        real = self._real(path, follow_links=True)
        with open(real, "rb") as fh:
            for chunk in iter(lambda: fh.read(chunk_size), b""):
                digest.update(chunk)
        return digest.hexdigest()


class TskFS(EvidenceFS):
    """Disk image access via pytsk3 (optional dependency)."""

    name = "tsk"

    def __init__(self, image_path: str, offset: int | None = None, partition: int | None = None):
        try:
            import pytsk3  # noqa: F401
        except ImportError as e:  # pragma: no cover - depends on environment
            raise RuntimeError("Disk-image analysis requires pytsk3: pip install pytsk3") from e
        import pytsk3

        self._tsk = pytsk3
        self.image_path = image_path
        self.img = self._open_image(image_path)
        self.partitions: list[dict] = []
        self.fs = None
        self.offset = 0
        if offset is not None:
            self.fs = pytsk3.FS_Info(self.img, offset=offset)
            self.offset = offset
        else:
            self.fs, self.offset = self._auto_fs(partition)
        ftype = str(self.fs.info.ftype)
        self.fs_type = ftype
        self.case_insensitive = "NTFS" in ftype.upper() or "FAT" in ftype.upper() or "EXFAT" in ftype.upper()

    def _open_image(self, path: str):
        pytsk3 = self._tsk
        low = path.lower()
        if low.endswith((".e01", ".ex01")):
            try:
                import pyewf
            except ImportError as e:  # pragma: no cover
                raise RuntimeError("E01 images require pyewf (libewf-python)") from e

            class EwfImg(pytsk3.Img_Info):
                def __init__(self, handle):
                    self._h = handle
                    super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

                def close(self):
                    self._h.close()

                def read(self, off, size):
                    self._h.seek(off)
                    return self._h.read(size)

                def get_size(self):
                    return self._h.get_media_size()

            h = pyewf.handle()
            h.open(pyewf.glob(path))
            return EwfImg(h)
        return pytsk3.Img_Info(path)

    def _auto_fs(self, partition: int | None):
        pytsk3 = self._tsk
        candidates: list[int] = []
        try:
            vol = pytsk3.Volume_Info(self.img)
            block = vol.info.block_size
            for part in vol:
                desc = part.desc.decode(errors="replace") if isinstance(part.desc, bytes) else str(part.desc)
                self.partitions.append({"addr": part.addr, "start": part.start, "len": part.len, "desc": desc})
                if part.len > 2048 and part.flags == pytsk3.TSK_VS_PART_FLAG_ALLOC:
                    candidates.append(part.start * block)
        except IOError:
            candidates = [0]
        if partition is not None:
            if partition >= len(candidates):
                raise RuntimeError(f"partition index {partition} not found; candidates: {candidates}")
            return pytsk3.FS_Info(self.img, offset=candidates[partition]), candidates[partition]
        best = None
        for off in candidates:
            try:
                fs = pytsk3.FS_Info(self.img, offset=off)
            except IOError:
                continue
            for marker in ("/etc", "/Windows", "/windows"):
                try:
                    fs.open_dir(marker)
                    return fs, off
                except IOError:
                    pass
            best = best or (fs, off)
        if best is None:
            raise RuntimeError("no readable filesystem found in image")
        return best

    def _meta_from_entry(self, path: str, f, deleted: bool = False) -> FileMeta:
        pytsk3 = self._tsk
        meta = f.info.meta
        name = f.info.name
        is_dir = False
        is_link = False
        size = 0
        mt = at = ct = cr = None
        inode = None
        if meta is not None:
            is_dir = meta.type == pytsk3.TSK_FS_META_TYPE_DIR
            is_link = meta.type == pytsk3.TSK_FS_META_TYPE_LNK
            size = meta.size
            mt, at, ct, cr = _ts(meta.mtime), _ts(meta.atime), _ts(meta.ctime), _ts(getattr(meta, "crtime", 0))
            inode = meta.addr
        elif name is not None:
            is_dir = name.type == pytsk3.TSK_FS_NAME_TYPE_DIR
        target = None
        if is_link and size and size < 4096:
            try:
                target = f.read_random(0, size).decode(errors="replace")
            except IOError:
                target = None
        return FileMeta(path=path, size=size, mtime=mt, atime=at, ctime=ct, crtime=cr, is_dir=is_dir,
                        is_symlink=is_link, link_target=target, deleted=deleted, inode=inode)

    def stat(self, path: str) -> FileMeta | None:
        try:
            f = self.fs.open(path if path.startswith("/") else "/" + path)
        except (IOError, OSError):
            return None
        return self._meta_from_entry("/" + path.strip("/") if path.strip("/") else "/", f)

    def listdir(self, path: str, include_deleted: bool = False) -> list[FileMeta]:
        pytsk3 = self._tsk
        d = self.fs.open_dir(path if path.startswith("/") else "/" + path)
        out = []
        for f in d:
            nm = f.info.name.name.decode("utf-8", errors="replace")
            if nm in (".", ".."):
                continue
            unalloc = bool(int(f.info.name.flags) & int(pytsk3.TSK_FS_NAME_FLAG_UNALLOC))
            if unalloc and not include_deleted:
                continue
            p = (path.rstrip("/") + "/" + nm) if path.strip("/") else "/" + nm
            out.append(self._meta_from_entry(p, f, deleted=unalloc))
        return sorted(out, key=lambda m: m.path)

    def read_bytes(self, path: str, max_size: int = MAX_READ) -> bytes:
        f = self.fs.open(path if path.startswith("/") else "/" + path)
        size = f.info.meta.size if f.info.meta else 0
        if size > max_size:
            raise ValueError(f"evidence file exceeds {max_size} byte read limit: {path}")
        return f.read_random(0, size) if size else b""

    def hash_file(self, path: str, chunk_size: int = 1024 * 1024) -> str:
        f = self.fs.open(path if path.startswith("/") else "/" + path)
        size = f.info.meta.size if f.info.meta else 0
        digest = hashlib.sha256()
        offset = 0
        while offset < size:
            chunk = f.read_random(offset, min(chunk_size, size - offset))
            if not chunk:
                raise OSError(f"short read while hashing evidence file: {path}")
            digest.update(chunk)
            offset += len(chunk)
        return digest.hexdigest()

    def read_deleted(self, meta: FileMeta, max_size: int = 1024 * 1024) -> bytes | None:
        """Best-effort read of a deleted file's content through its (possibly reused) inode."""
        if meta.inode is None:
            return None
        try:
            f = self.fs.open_meta(inode=meta.inode)
            size = min(f.info.meta.size, max_size)
            return f.read_random(0, size) if size else None
        except (IOError, OSError, AttributeError):
            return None


def open_evidence(root: str | None = None, image: str | None = None, offset: int | None = None,
                  partition: int | None = None) -> EvidenceFS | None:
    if root:
        return DirectoryFS(root)
    if image:
        return TskFS(image, offset=offset, partition=partition)
    return None
