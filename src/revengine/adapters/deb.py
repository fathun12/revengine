"""Describe Debian packages (.deb): control fields, maintainer scripts, file inventory. Pure Python, read-only; nothing is installed or run."""

from __future__ import annotations

import bz2
import lzma
import mmap
import re
import tarfile
import zlib
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "deb"

LIMIT = "tanda tangan paket tidak diverifikasi; teks skrip maintainer tidak ditampilkan; md5sums hanya dicocokkan lewat nama berkas (isi tidak di-hash); dibaca dari implementasi REA, belum diuji berkas .deb nyata"
AR_MAGIC = b"!<arch>\n"
AR_HEADER = 60
MAX_MEMBERS = 1000
MAX_CONTROL = 16 << 20
MAX_DATA = 1 << 30
MAX_ENTRIES = 200_000
WANT_MAX = 1 << 20
CHUNK = 1 << 16
SCRIPTS = ("preinst", "postinst", "prerm", "postrm", "config")
WANTED = {"control", "conffiles", "md5sums", *SCRIPTS}
RELATIONS = ("Depends", "Pre-Depends", "Recommends", "Suggests", "Conflicts", "Breaks", "Replaces", "Provides")
SUFFIXES = {"": "none", ".gz": "gzip", ".xz": "xz", ".zst": "zstd", ".bz2": "bzip2", ".lzma": "lzma"}
MD5_LINE = re.compile(r"^[0-9a-fA-F]{32} [ *](.*)$")


def available() -> bool:
    return True


def _members(d) -> list[tuple[str, int, int]]:
    """(name, data offset, data size) for each ar member."""
    out: list[tuple[str, int, int]] = []
    pos = len(AR_MAGIC)
    total = len(d)
    while pos + AR_HEADER <= total:
        if len(out) >= MAX_MEMBERS:
            raise ValueError(f"lebih dari {MAX_MEMBERS} anggota ar")
        head = bytes(d[pos : pos + AR_HEADER])
        if head[58:60] != b"`\n":
            raise ValueError(f"header ar rusak di offset {pos}")
        try:
            stored = int(head[48:58].decode("ascii").strip())
        except ValueError:
            raise ValueError(f"ukuran anggota ar tidak terbaca di offset {pos}") from None
        if stored < 0:
            raise ValueError(f"ukuran anggota ar negatif di offset {pos}")
        name = head[:16].decode("latin-1").strip()
        start = pos + AR_HEADER
        size = stored
        if name.startswith("#1/"):
            try:
                n = int(name[3:])
            except ValueError:
                raise ValueError(f"nama panjang BSD ar tidak terbaca di offset {pos}") from None
            if n > stored or start + n > total:
                raise ValueError("nama panjang BSD ar melewati anggota")
            name = bytes(d[start : start + n]).split(b"\0")[0].decode("utf-8", "replace")
            start += n
            size -= n
        else:
            name = name.rstrip("/")
        if start + size > total:
            raise ValueError(f"anggota ar {name} melewati akhir berkas")
        out.append((name, start, size))
        pos += AR_HEADER + stored + (stored % 2)
    return out


class _Stream:
    """File-like reader that decompresses an ar member in chunks and refuses to grow past a limit."""

    def __init__(self, d, start: int, size: int, kind: str, limit: int) -> None:
        self.d = d
        self.pos = start
        self.end = start + size
        self.limit = limit
        self.total = 0
        self.buf = b""
        self.done = False
        self.dec = self._decoder(kind)

    @staticmethod
    def _decoder(kind: str):
        if kind == "gzip":
            return zlib.decompressobj(31)
        if kind == "xz":
            return lzma.LZMADecompressor()
        if kind == "lzma":
            return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        if kind == "bzip2":
            return bz2.BZ2Decompressor()
        if kind == "zstd":
            try:
                from compression import zstd
            except ImportError:
                raise ValueError("zstd butuh Python 3.14") from None
            return zstd.ZstdDecompressor()
        return None

    def _fill(self) -> None:
        if self.pos >= self.end or getattr(self.dec, "eof", False):
            self.done = True
            return
        chunk = bytes(self.d[self.pos : min(self.pos + CHUNK, self.end)])
        self.pos += len(chunk)
        data = chunk if self.dec is None else self.dec.decompress(chunk)
        self.total += len(data)
        if self.total > self.limit:
            raise ValueError(f"isi mengembang melewati batas {self.limit} byte")
        self.buf += data

    def read(self, n: int = -1) -> bytes:
        while (n < 0 or len(self.buf) < n) and not self.done:
            self._fill()
        if n < 0:
            out, self.buf = self.buf, b""
        else:
            out, self.buf = self.buf[:n], self.buf[n:]
        return out


def _norm(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name.rstrip("/") or "."


def _tar(d, member, limit: int, wanted: set[str], notes: list[str]):
    """Walk a tar member; return (entries, wanted small files)."""
    name, start, size = member
    suffix = name.split(".tar", 1)[1]
    kind = SUFFIXES.get(suffix)
    if kind is None:
        notes.append(f"{name}: kompresi {suffix or '?'} tidak didukung")
        return [], {}
    entries: list[tuple[str, str, int, int, str]] = []
    files: dict[str, bytes] = {}
    try:
        stream = _Stream(d, start, size, kind, limit)
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for ti in tar:
                if len(entries) >= MAX_ENTRIES:
                    notes.append(f"{name}: daftar dipotong di {MAX_ENTRIES} entri")
                    break
                path = _norm(ti.name)
                if ti.isdir():
                    kind_name = "dir"
                elif ti.issym():
                    kind_name = "symlink"
                elif ti.islnk():
                    kind_name = "hardlink"
                elif ti.isreg():
                    kind_name = "file"
                else:
                    kind_name = "other"
                entries.append((path, kind_name, ti.mode, ti.size, ti.linkname if kind_name in ("symlink", "hardlink") else ""))
                if path in wanted and kind_name == "file" and ti.size <= WANT_MAX:
                    f = tar.extractfile(ti)
                    if f is not None:
                        files[path] = f.read()
    except Exception as exc:  # decoders raise many unrelated error types
        notes.append(f"{name}: {type(exc).__name__}: {exc}")
    return entries, files


def _fields(text: str) -> dict[str, str]:
    """First deb822 paragraph, keys lowercased."""
    out: dict[str, str] = {}
    key = ""
    for line in text.splitlines():
        if not line.strip():
            if out:
                break
            continue
        if line[0] in " \t":
            if key:
                out[key] += "\n" + line.strip()
            continue
        k, sep, v = line.partition(":")
        if not sep:
            continue
        key = k.strip().lower()
        out.setdefault(key, v.strip())
    return out


def _md5_paths(text: str) -> tuple[list[str], int]:
    paths: list[str] = []
    unread = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        m = MD5_LINE.match(line)
        if m is None:
            unread += 1
            continue
        paths.append(_norm(m.group(1)))
    return paths, unread


def _lines(data: bytes) -> int:
    return sum(1 for line in data.decode("utf-8", "replace").splitlines() if line.strip())


def _describe(d, members, report: Report) -> None:
    roles: dict[str, tuple[str, int, int]] = {}
    for m in members:
        name = m[0]
        if name == "debian-binary":
            role = "debian-binary"
        elif name.startswith("control.tar"):
            role = "control"
        elif name.startswith("data.tar"):
            role = "data"
        else:
            role = ""
        if role and role not in roles:
            roles[role] = m
    _, s, n = roles["debian-binary"]
    fmt = bytes(d[s : s + min(n, 16)]).decode("ascii", "replace").strip()
    notes: list[str] = []
    files: dict[str, bytes] = {}
    if "control" in roles:
        _, files = _tar(d, roles["control"], MAX_CONTROL, WANTED, notes)
    data_entries: list[tuple[str, str, int, int, str]] = []
    if "data" in roles:
        data_entries, _ = _tar(d, roles["data"], MAX_DATA, set(), notes)
    for role in ("control", "data"):
        if role not in roles:
            notes.append(f"tidak ada anggota {role}.tar")

    control = files.get("control")
    fields = _fields(control.decode("utf-8", "replace")) if control is not None else {}
    pkg = fields.get("package", "?")
    ver = fields.get("version", "?")
    summary = [f"Paket Debian: {pkg} {ver} ({fields.get('architecture', '?')})", f"Format debian-binary: {fmt or '?'}"]
    for label, key in (("Maintainer", "maintainer"), ("Section", "section"), ("Prioritas", "priority"), ("Homepage", "homepage"), ("Sumber", "source"), ("Multi-Arch", "multi-arch"), ("Essential", "essential")):
        if fields.get(key):
            summary.append(f"{label}: {fields[key]}")
    if fields.get("installed-size"):
        summary.append(f"Installed-Size: {fields['installed-size']} KiB")
    if fields.get("description"):
        summary.append(f"Deskripsi: {fields['description'].splitlines()[0]}")
    for rel in RELATIONS:
        value = fields.get(rel.lower())
        if not value:
            continue
        items = [g.strip() for g in value.replace("\n", " ").split(",") if g.strip()]
        more = f" (+{len(items) - 12} lagi)" if len(items) > 12 else ""
        summary.append(f"{rel}: {', '.join(items[:12])}{more}")

    scripts = []
    for s_name in SCRIPTS:
        data = files.get(s_name)
        if data is None:
            continue
        first = data.split(b"\n", 1)[0].decode("utf-8", "replace").strip() if data.startswith(b"#!") else "tanpa #!"
        scripts.append(f"{s_name} ({first}, {len(data)} byte)")
    if scripts:
        summary.append("Skrip maintainer: " + ", ".join(scripts))
    if "conffiles" in files:
        summary.append(f"conffiles: {_lines(files['conffiles'])} berkas konfigurasi")

    counts = {"file": 0, "dir": 0, "symlink": 0, "hardlink": 0, "other": 0}
    executable = 0
    setid = 0
    for _, kind, mode, _, _ in data_entries:
        counts[kind] += 1
        if kind == "file" and mode & 0o111:
            executable += 1
        if kind == "file" and mode & 0o6000:
            setid += 1
    if data_entries:
        summary.append(f"Isi data: {counts['file']} berkas, {counts['dir']} folder, {counts['symlink'] + counts['hardlink']} tautan; {executable} berkas executable")
        if setid:
            summary.append(f"Berkas setuid/setgid: {setid}")

    detail: list[str] = []
    missing_data: list[str] = []
    missing_md5: list[str] = []
    if "md5sums" in files and data_entries:
        listed, unread = _md5_paths(files["md5sums"].decode("utf-8", "replace"))
        inventory = {p for p, k, _, _, _ in data_entries if k in ("file", "hardlink")}
        listed_set = set(listed)
        missing_data = [p for p in listed if p not in inventory]
        missing_md5 = sorted(inventory - listed_set)
        present = len(listed) - len(missing_data)
        summary.append(f"Cek md5sums: {len(listed)} tercatat, {present} ada di data, {len(missing_data)} tidak ada di data, {len(missing_md5)} berkas data tanpa md5")
        if unread:
            notes.append(f"{unread} baris md5sums bukan baris digest dan tidak dibandingkan")
    elif "md5sums" in files:
        notes.append("md5sums ada tetapi data.tar tidak terbaca: cek silang tidak diketahui")
    for note in notes:
        summary.append(f"Peringatan: {note}")

    for p in missing_data[:100]:
        detail.append(f"md5sums tanpa berkas data: {p}")
    for p in missing_md5[:100]:
        detail.append(f"berkas data tanpa md5sums: {p}")
    for path, kind, mode, size, link in data_entries[:500]:
        detail.append(f"{kind} {mode & 0o7777:04o} {size} {path}" + (f" -> {link}" if link else ""))
    report.sections.append(
        Section(
            "Paket Debian", headline=f"Debian: {pkg} {ver}", summary=summary, detail=detail,
            source="kontainer ar, control.tar dan data.tar dibaca lewat tarfile", limit=LIMIT, finding="pengamatan",
        )
    )


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            if bytes(d[:8]) != AR_MAGIC or bytes(d[8:21]) != b"debian-binary":
                return
            _describe(d, _members(d), report)
    except (OSError, ValueError) as exc:
        report.sections.append(Section("Paket Debian", summary=[f"Gagal membaca: {exc}"], source="kontainer ar", limit=LIMIT, finding="tidak diketahui"))