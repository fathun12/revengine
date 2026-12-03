"""Read Image4 containers (IM4P payload, IM4M manifest, IM4R restore info, IMG4 bundle) from DER. Pure Python, read-only; nothing is decrypted or decompressed."""

from __future__ import annotations

import mmap
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "image4"

LIMIT = "tidak mendekripsi payload, tidak mengembang payload terkompres, tidak memeriksa tanda tangan atau sertifikat; IV dan kunci keybag tidak ditampilkan; nilai restore info disembunyikan; dibaca dari docs REA (image4.ts tidak dibaca), baru teruji data tiruan"
MAX_ELEMENTS = 4096
MAX_PROPERTIES = 256
MAX_DEPTH = 16
MAX_STRING = 4096
LZFSE = (b"bvx2", b"bvx1", b"bvxn", b"bvx-")


def available() -> bool:
    return True


class _Der:
    def __init__(self, d) -> None:
        self.d = d
        self.n = 0

    def read(self, pos: int, end: int) -> tuple:
        """(class, constructed, number, content start, content end, next)."""
        d = self.d
        if pos >= end:
            raise ValueError("terpotong")
        self.n += 1
        if self.n > MAX_ELEMENTS:
            raise ValueError(f"lebih dari {MAX_ELEMENTS} elemen DER")
        b = d[pos]
        pos += 1
        cls, cons, num = b >> 6, bool(b & 0x20), b & 0x1F
        if num == 0x1F:
            num = 0
            for count in range(1, 7):
                if pos >= end:
                    raise ValueError("terpotong")
                x = d[pos]
                pos += 1
                num = (num << 7) | (x & 0x7F)
                if not x & 0x80:
                    break
            else:
                raise ValueError("tag tinggi lebih dari lima oktet")
        if pos >= end:
            raise ValueError("terpotong")
        length = d[pos]
        pos += 1
        if length == 0x80:
            if not cons:
                raise ValueError("panjang tak tentu pada nilai primitif")
            p = pos
            while True:
                if p + 2 > end:
                    raise ValueError("terpotong")
                if d[p] == 0 and d[p + 1] == 0:
                    break
                p = self.read(p, end)[5]
            return cls, cons, num, pos, p, p + 2
        if length & 0x80:
            k = length & 0x7F
            if k == 0 or k > 8 or pos + k > end:
                raise ValueError("panjang DER tidak valid")
            length = int.from_bytes(d[pos : pos + k], "big")
            pos += k
        if length > end - pos:
            raise ValueError("terpotong")
        return cls, cons, num, pos, pos + length, pos + length

    def children(self, start: int, end: int) -> list[tuple]:
        out = []
        pos = start
        while pos < end:
            el = self.read(pos, end)
            out.append(el)
            pos = el[5]
        return out

    def text(self, el: tuple) -> str:
        if el[0] != 0 or el[2] not in (0x16, 0x0C, 0x13) or el[4] - el[3] > MAX_STRING:
            return ""
        return bytes(self.d[el[3] : el[4]]).decode("latin-1")

    def integer(self, el: tuple) -> int | None:
        if el[0] != 0 or el[2] != 2 or el[4] == el[3]:
            return None
        return int.from_bytes(self.d[el[3] : el[4]], "big", signed=True)

    def value(self, el: tuple) -> str:
        size = el[4] - el[3]
        if el[0] == 0 and el[2] == 2:
            if size > 16:
                return f"(integer {size} byte dihilangkan)"
            return str(self.integer(el))
        if el[0] == 0 and el[2] == 1:
            return "true" if size and self.d[el[3]] else "false"
        if el[0] == 0 and el[2] == 4:
            return bytes(self.d[el[3] : el[4]]).hex() if size <= 64 else f"(octet {size} byte dihilangkan)"
        text = self.text(el)
        return text if text else f"(tag {el[2]}, {size} byte)"


def _props(der: _Der, start: int, end: int, prefix: list[str], out: list[tuple[str, str]], depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ValueError("DER terlalu dalam")
    for el in der.children(start, end):
        cls, cons, num, cs, ce, _ = el
        if cls == 3 and cons:
            inner = der.children(cs, ce)
            if inner and inner[0][0] == 0 and inner[0][2] == 0x10:
                kids = der.children(inner[0][3], inner[0][4])
                if len(kids) >= 2 and kids[0][2] == 0x16:
                    name = der.text(kids[0])
                    value = kids[1]
                    if value[0] == 0 and value[2] == 0x11:
                        _props(der, value[3], value[4], prefix + [name], out, depth + 1)
                    else:
                        out.append((".".join(prefix + [name]), der.value(value)))
                        if len(out) > MAX_PROPERTIES:
                            raise ValueError(f"lebih dari {MAX_PROPERTIES} properti")
        elif cls == 0 and num == 0x11:
            _props(der, cs, ce, prefix, out, depth + 1)


def _keybag(der: _Der, el: tuple) -> str:
    try:
        seq = der.children(el[3], el[4])
        if len(seq) != 1 or seq[0][2] != 0x10:
            return "keybag ada tetapi bentuknya tidak dikenal"
        types = []
        for entry in der.children(seq[0][3], seq[0][4]):
            kids = der.children(entry[3], entry[4])
            types.append(der.integer(kids[0]) if kids else None)
        return f"keybag: {len(types)} entri (tipe {', '.join(str(t) for t in types[:8])}); IV dan kunci tidak ditampilkan"
    except (ValueError, IndexError):
        return "keybag ada tetapi tidak terbaca"


def _im4p(der: _Der, root: tuple, lines: list[str]) -> None:
    d = der.d
    kids = der.children(root[3], root[4])
    if len(kids) < 4:
        raise ValueError("IM4P kurang dari empat elemen")
    typ, desc, payload = der.text(kids[1]), der.text(kids[2]), kids[3]
    size = payload[4] - payload[3]
    magic = bytes(d[payload[3] : payload[3] + min(size, 16)])
    lines.append(f"Payload IM4P: tipe {typ!r}, deskripsi {desc!r}, {size} byte tersimpan pada offset {payload[3]}")
    keybag = comp = None
    extra = 0
    for k in kids[4:]:
        if k[0] == 0 and k[2] == 4 and keybag is None and comp is None:
            keybag = k
        elif k[0] == 0 and k[2] == 0x10 and comp is None:
            comp = k
        elif k[0] == 2 and k[2] == 0:
            lines.append("Properti payload (PAYP) ada, tidak didekode")
        else:
            extra += 1
    compression = "tidak diketahui" if keybag is not None else "tidak terkompres (dugaan)"
    if comp is not None:
        parts = der.children(comp[3], comp[4])
        algo = der.integer(parts[0]) if parts else None
        usize = der.integer(parts[1]) if len(parts) > 1 else None
        compression = f"algoritma {algo}" + (" (LZFSE)" if algo == 1 else "") + f", ukuran asli {usize}"
    elif magic[:4] in LZFSE:
        compression = f"LZFSE ({magic[:4].decode()})"
    elif magic[:8] == b"complzss" and len(magic) >= 16:
        compression = f"complzss, ukuran asli {int.from_bytes(magic[12:16], 'big')}"
    lines.append(f"Kompresi: {compression}")
    if keybag is not None:
        lines.append("Payload terenkripsi (ada keybag), " + _keybag(der, keybag))
    if extra:
        lines.append(f"{extra} elemen payload di luar slot yang dikenal")


def _im4m(der: _Der, root: tuple, lines: list[str], detail: list[str]) -> None:
    kids = der.children(root[3], root[4])
    if len(kids) < 3:
        raise ValueError("IM4M kurang dari tiga elemen")
    version = der.integer(kids[1])
    props: list[tuple[str, str]] = []
    if kids[2][0] == 0 and kids[2][2] == 0x11:
        _props(der, kids[2][3], kids[2][4], [], props)
    lines.append(f"Manifest IM4M: versi {version}, {len(props)} properti")
    shown = [f"{k}={v}" for k, v in props]
    lines += [f"  {s}" for s in shown[:40]]
    if len(shown) > 40:
        lines.append(f"  ... (+{len(shown) - 40} properti lagi, lihat detail)")
    detail += [f"manifest {s}" for s in shown]
    if len(kids) > 3:
        lines.append(f"Ukuran tanda tangan: {kids[3][4] - kids[3][3]} byte (tidak diverifikasi)")
    if len(kids) > 4:
        lines.append(f"Ukuran rantai sertifikat: {kids[4][4] - kids[4][3]} byte (tidak diverifikasi)")


def _im4r(der: _Der, root: tuple, lines: list[str]) -> None:
    kids = der.children(root[3], root[4])
    props: list[tuple[str, str]] = []
    if len(kids) > 1 and kids[1][2] == 0x11:
        _props(der, kids[1][3], kids[1][4], [], props)
    lines.append("Restore info IM4R: properti " + (", ".join(k for k, _ in props) if props else "(kosong)") + "; nilai disembunyikan")


def _describe(d, report: Report) -> None:
    der = _Der(d)
    root = der.read(0, len(d))
    if root[0] != 0 or not root[1] or root[2] != 0x10:
        raise ValueError("akar bukan SEQUENCE DER")
    kids = der.children(root[3], root[4])
    magic = der.text(kids[0]) if kids else ""
    lines = [f"Kontainer Image4: {magic}"]
    detail: list[str] = []
    if magic == "IM4P":
        _im4p(der, root, lines)
    elif magic == "IM4M":
        _im4m(der, root, lines, detail)
    elif magic == "IMG4":
        for k in kids[1:]:
            if k[0] == 0 and k[2] == 0x10:
                _im4p(der, k, lines)
            elif k[0] == 2 and k[2] == 0:
                inner = der.children(k[3], k[4])
                if inner:
                    _im4m(der, inner[0], lines, detail)
            elif k[0] == 2 and k[2] == 1:
                inner = der.children(k[3], k[4])
                if inner:
                    _im4r(der, inner[0], lines)
    else:
        raise ValueError(f"magic {magic!r} bukan IM4P, IM4M, atau IMG4")
    trailing = len(d) - root[5]
    if trailing > 0:
        lines.append(f"Peringatan: {trailing} byte setelah akhir kontainer tidak diperiksa")
    report.sections.append(
        Section(
            "Image4", headline=f"Image4: {magic}", summary=lines, detail=detail,
            source="struktur DER: IA5String magic, OCTET STRING payload, SET manifest", limit=LIMIT, finding="pengamatan",
        )
    )


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            _describe(d, report)
    except (OSError, ValueError, IndexError) as exc:
        report.sections.append(Section("Image4", summary=[f"Gagal membaca: {exc}"], source="struktur DER", limit=LIMIT, finding="tidak diketahui"))