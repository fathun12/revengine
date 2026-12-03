"""Describe Erlang BEAM modules: chunk list, atoms, exports, imports, lambdas, code header. Pure Python, read-only; bytecode is not decoded."""

from __future__ import annotations

import hashlib
import mmap
import struct
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "beam"

LIMIT = "bytecode tidak dieksekusi atau diurai; LitT tidak diinflate; Attr dan CInf tidak didekode; nama atom hanya isi tabel, tidak membuktikan asal kompiler; dibaca dari implementasi REA, baru teruji data tiruan dan belum berkas BEAM nyata"
MAX_CHUNKS = 10_000
MAX_ATOMS = 100_000
MAX_ROWS = 100_000
MAX_TABLE_BYTES = 32 << 20
KEEP = {"AtU8", "Atom", "ExpT", "ImpT", "FunT"}


class BeamError(ValueError):
    pass


def available() -> bool:
    return True


def _u32(d, at: int) -> int:
    return struct.unpack_from(">I", d, at)[0]


def _sha(d, offset: int, size: int) -> str:
    h = hashlib.sha256()
    for at in range(offset, offset + size, 1 << 20):
        h.update(d[at : min(at + (1 << 20), offset + size)])
    return h.hexdigest()


def _atom_len(p: bytes, at: int, compact: bool) -> tuple[int, int]:
    if at >= len(p):
        raise BeamError("terpotong: tabel atom")
    first = p[at]
    if not compact:
        return first, at + 1
    if first & 7:
        raise BeamError("panjang atom bukan tag u")
    if not first & 8:
        return first >> 4, at + 1
    if not first & 0x10:
        if at + 1 >= len(p):
            raise BeamError("terpotong: tabel atom")
        return ((first >> 5) << 8) | p[at + 1], at + 2
    code = first >> 5
    if code == 7:
        raise BeamError("pengkodean panjang atom meluap")
    n = code + 2
    at += 1
    if n > len(p) - at:
        raise BeamError("terpotong: tabel atom")
    value = int.from_bytes(p[at : at + n], "big")
    if value > 2**63 - 1:
        raise BeamError("pengkodean panjang atom meluap")
    return value, at + n


def _atoms(p: bytes, utf8: bool) -> tuple[list[str], int, int]:
    """(atoms, declared count, trailing bytes; -1 when the list was cut)."""
    if len(p) < 4:
        raise BeamError("terpotong: tabel atom")
    raw = struct.unpack_from(">i" if utf8 else ">I", p, 0)[0]
    compact = utf8 and raw < 0
    count = -raw if compact else raw
    if count > len(p) - 4:
        raise BeamError("terpotong: tabel atom")
    out: list[str] = []
    at = 4
    for i in range(1, min(count, MAX_ATOMS) + 1):
        length, at = _atom_len(p, at, compact)
        if length > len(p) - at - (count - i):
            raise BeamError("terpotong: tabel atom")
        try:
            out.append(p[at : at + length].decode("utf-8" if utf8 else "latin-1"))
        except UnicodeDecodeError:
            raise BeamError("nama atom bukan UTF-8 valid") from None
        at += length
    return out, count, (len(p) - at if count <= MAX_ATOMS else -1)


def _rows(p: bytes, width: int, label: str) -> tuple[int, list[tuple[int, ...]], int]:
    if len(p) < 4:
        raise BeamError(f"terpotong: tabel {label}")
    count = _u32(p, 0)
    used = 4 + count * width * 4
    if used > len(p):
        raise BeamError(f"terpotong: tabel {label}")
    rows = [struct.unpack_from(f">{width}I", p, 4 + i * width * 4) for i in range(min(count, MAX_ROWS))]
    return count, rows, len(p) - used


def _parse(d) -> dict:
    size = len(d)
    head = bytes(d[: min(4, size)])
    if head != b"FOR1"[: len(head)]:
        raise BeamError("bukan kontainer FOR1")
    if size < 12:
        raise BeamError("terpotong: kurang dari 12 byte")
    form = _u32(d, 4)
    if form < 4:
        raise BeamError("ukuran form lebih kecil dari tag BEAM")
    if 8 + form > size:
        raise BeamError(f"terpotong: form menyatakan {form} byte, berkas hanya punya {size - 8}")
    if bytes(d[8:12]) != b"BEAM":
        raise BeamError("tipe form bukan BEAM")
    end = 8 + form
    notes: list[str] = []
    chunks: list[tuple[str, int, int, str]] = []
    keep: dict[str, bytes] = {}
    code_info = None
    at = 12
    while at < end:
        if end - at < 8:
            raise BeamError("terpotong: header chunk")
        name = bytes(d[at : at + 4]).decode("latin-1")
        n = _u32(d, at + 4)
        pay = at + 8
        if n > end - pay:
            raise BeamError("payload chunk melewati form")
        padded = pay + n + (-n % 4)
        if padded > end:
            raise BeamError("padding chunk melewati form")
        if len(chunks) >= MAX_CHUNKS:
            raise BeamError(f"lebih dari {MAX_CHUNKS} chunk")
        chunks.append((name, at, n, _sha(d, pay, n)))
        if name in KEEP:
            if n <= MAX_TABLE_BYTES:
                keep[name] = bytes(d[pay : pay + n])
            else:
                notes.append(f"chunk {name} {n} byte terlalu besar, tidak dibaca")
        elif name == "Code" and code_info is None:
            code_info = (at, n, bytes(d[pay : pay + min(n, 20)]))
        at = padded

    atoms = None
    fmt = ""
    atom_count = 0
    utf8, legacy = keep.get("AtU8"), keep.get("Atom")
    use_utf8 = utf8 is not None and (len(utf8) > 0 or legacy is None)
    chosen = utf8 if use_utf8 else legacy
    if chosen is not None:
        fmt = "AtU8" if use_utf8 else "Atom"
        atoms, atom_count, trail = _atoms(chosen, use_utf8)
        if trail < 0:
            notes.append(f"tabel atom dipotong di {MAX_ATOMS} atom")
        elif trail > 0:
            notes.append(f"tabel {fmt} punya {trail} byte sisa yang tidak diperiksa")
    tables: dict[str, tuple[int, list[tuple[int, ...]]]] = {}
    for name, width in (("ExpT", 3), ("ImpT", 3), ("FunT", 6)):
        p = keep.get(name)
        if p is None or (name == "FunT" and len(p) == 0):
            continue
        count, rows, trail = _rows(p, width, name)
        tables[name] = (count, rows)
        if trail:
            notes.append(f"tabel {name} punya {trail} byte sisa yang tidak diperiksa")
    code = None
    if code_info is not None:
        offset, n, header = code_info
        if n < 20 or len(header) < 20:
            raise BeamError("terpotong: chunk Code")
        info = _u32(header, 0)
        if info < 16 or info > n - 4:
            raise BeamError("ukuran header Code tidak valid")
        code = {
            "set": _u32(header, 4), "opcode_max": _u32(header, 8), "labels": _u32(header, 12), "functions": _u32(header, 16),
            "offset": offset + 8 + 4 + info, "bytes": n - 4 - info,
        }
    if size > end:
        notes.append(f"{size - end} byte setelah akhir form FOR1 tidak diperiksa")
    return {"chunks": chunks, "atoms": atoms, "fmt": fmt, "atom_count": atom_count, "tables": tables, "code": code, "notes": notes}


def _atom(atoms: list[str] | None, index: int) -> str:
    return atoms[index - 1] if atoms and 1 <= index <= len(atoms) else f"#{index}"


def _describe(d, report: Report) -> None:
    info = _parse(d)
    atoms = info["atoms"]
    module = atoms[0] if atoms else "?"
    summary = [f"Modul Erlang: {module}", "Chunk (%d): %s" % (len(info["chunks"]), ", ".join(c[0] for c in info["chunks"][:40]))]
    if atoms is not None:
        summary.append(f"Atom: {info['atom_count']} ({info['fmt']})")
    detail = [f"chunk {name} offset {at} payload {n} byte sha256 {digest[:16]}" for name, at, n, digest in info["chunks"]]
    tables = info["tables"]
    if "ExpT" in tables:
        count, rows = tables["ExpT"]
        names = [f"{_atom(atoms, r[0])}/{r[1]}" for r in rows]
        summary.append(f"Ekspor ({count}): " + ", ".join(names[:30]) + (f" (+{count - 30} lagi)" if count > 30 else ""))
        detail += [f"ekspor {_atom(atoms, r[0])}/{r[1]} label {r[2]}" for r in rows[:500]]
    if "ImpT" in tables:
        count, rows = tables["ImpT"]
        names = [f"{_atom(atoms, r[0])}:{_atom(atoms, r[1])}/{r[2]}" for r in rows]
        summary.append(f"Impor ({count}): " + ", ".join(names[:30]) + (f" (+{count - 30} lagi)" if count > 30 else ""))
        detail += [f"impor {n}" for n in names[:500]]
    if "FunT" in tables:
        count, rows = tables["FunT"]
        names = [f"{_atom(atoms, r[0])}/{r[1]}" for r in rows]
        summary.append(f"Lambda ({count}): " + ", ".join(names[:30]) + (f" (+{count - 30} lagi)" if count > 30 else ""))
    code = info["code"]
    if code is not None:
        summary.append(
            f"Code: set instruksi {code['set']}, opcode maks {code['opcode_max']}, {code['labels']} label, {code['functions']} fungsi, "
            f"instruksi mulai offset {code['offset']} ({code['bytes']} byte)"
        )
    summary += [f"Peringatan: {n}" for n in info["notes"]]
    report.sections.append(
        Section(
            "Erlang BEAM", headline=f"BEAM: modul {module}", summary=summary, detail=detail,
            source="kontainer FOR1/BEAM: tabel atom, ExpT, ImpT, FunT, header Code", limit=LIMIT, finding="pengamatan",
        )
    )


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            _describe(d, report)
    except (OSError, ValueError, struct.error) as exc:
        report.sections.append(Section("Erlang BEAM", summary=[f"Gagal membaca: {exc}"], source="kontainer FOR1/BEAM", limit=LIMIT, finding="tidak diketahui"))