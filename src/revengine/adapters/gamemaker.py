"""Read a GameMaker game folder: data.win chunk list, asset names, and the tolerant JSON parameter files."""

from __future__ import annotations

import json
import re
import struct
from collections import Counter
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "gamemaker"
MAX_STRINGS = 400000
MAX_DETAIL = 20000
KEYWORDS = {
    "hp", "health", "gold", "money", "coin", "cost", "price", "exp", "xp", "score", "level", "damage",
    "food", "wood", "iron", "stone", "budget", "population", "loyalty", "stamina", "mana", "salary",
}
LABELS = {
    "TXTR": "tekstur gambar", "AUDO": "audio", "STRG": "string", "SPRT": "sprite", "SCPT": "script",
    "OBJT": "objek game", "ROOM": "ruangan", "SHDR": "shader", "SEQN": "sequence", "SOND": "suara",
    "GLOB": "script global", "CODE": "kode GML", "VARI": "variabel", "FUNC": "fungsi", "FONT": "font",
}
NAME_RE = re.compile(r"^(obj|spr|scr|snd|rm|room|bg|fnt|font|shd|tl|path|seq|ts)_\w+$")
TRAILING_COMMA = re.compile(r",(\s*[}\]])")


def available() -> bool:
    return True


def _hit(text: str) -> bool:
    return any(t in KEYWORDS for t in re.split(r"[^a-z0-9]+", text.lower()))


def _chunks(f, size: int) -> list[tuple[str, int, int]]:
    f.seek(0)
    head = f.read(8)
    if head[:4] != b"FORM":
        return []
    end = min(8 + struct.unpack("<I", head[4:8])[0], size)
    rows, pos = [], 8
    while pos + 8 <= end:
        f.seek(pos)
        name, length = f.read(4), struct.unpack("<I", f.read(4))[0]
        rows.append((name.decode("ascii", "replace"), pos + 8, length))
        pos += 8 + length
    return rows


def _strings(f, start: int, length: int) -> list[str]:
    f.seek(start)
    data = f.read(length)
    if len(data) < 4:
        return []
    count = struct.unpack_from("<I", data, 0)[0]
    if count > MAX_STRINGS or 4 + count * 4 > len(data):
        return []
    out = []
    for i in range(count):
        off = struct.unpack_from("<I", data, 4 + i * 4)[0] - start
        if off < 0 or off + 4 > len(data):
            continue
        n = struct.unpack_from("<I", data, off)[0]
        if n <= 2000 and off + 4 + n <= len(data):
            out.append(data[off + 4 : off + 4 + n].decode("utf-8", "replace"))
    return out


def _flatten(node, prefix: str = ""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix, node


def _game_section(data_win: Path) -> Section:
    size = data_win.stat().st_size
    with data_win.open("rb") as f:
        chunks = _chunks(f, size)
        if not chunks:
            note = "data.win bukan format GameMaker (FORM) yang dikenal"
            return Section("GameMaker", headline=note, summary=[note], finding="pengamatan")
        strg = next((c for c in chunks if c[0] == "STRG"), None)
        strings = _strings(f, strg[1], strg[2]) if strg else []
    names = [c[0] for c in chunks]
    top = sorted(chunks, key=lambda c: -c[2])[:6]
    summary = [f"data.win {size:,} byte, {len(chunks)} bagian"]
    summary.append("Terbesar: " + ", ".join(f"{n} {s:,} ({LABELS.get(n, '?')})" for n, _, s in top))
    if "CODE" in names:
        summary.append("Ada bagian CODE: game memakai bytecode GML, nama variabel bisa dibaca dari data.win")
    else:
        summary.append(
            "Tidak ada bagian CODE/VARI/FUNC: game dikompilasi YYC. Logika game ada di .exe sebagai kode native, "
            "bukan di data.win"
        )
    assets = [s for s in strings if NAME_RE.match(s)]
    if strings:
        prefixes = Counter(s.split("_")[0] for s in assets)
        summary.append(f"{len(strings)} string, {len(assets)} nama aset: " + ", ".join(f"{k} {n}" for k, n in prefixes.most_common()))
        keyed = [s for s in assets if _hit(s)]
        if keyed:
            summary.append(f"{len(keyed)} nama aset berbau trainer: " + ", ".join(keyed[:20]))
    else:
        summary.append("Daftar string (STRG) tidak terbaca (format berbeda dari yang diduga)")
    detail = [f"{n} {s:,}" for n, _, s in chunks] + ["", "== NAMA ASET =="] + assets[:MAX_DETAIL]
    return Section(
        "GameMaker",
        headline=f"GameMaker: {len(chunks)} bagian data.win, {len(assets)} nama aset" + ("" if "CODE" in names else ", dikompilasi YYC"),
        summary=summary,
        detail=detail,
        source="header FORM dan bagian STRG di data.win (dibaca langsung dari byte file)",
        limit="nama aset hanya nama, bukan isi atau nilai; pada game YYC logika dan variabel tidak ada di data.win",
        finding="pengamatan",
    )


def _useful(values: list) -> list:
    """Trainer-like numeric values: skip zeros and internal flags, one example per group."""
    out, seen = [], set()
    for k, v in values:
        if not _hit(k) or "_no_damage_" in k:
            continue
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v == 0:
            continue
        group = k.rpartition(".")[0]
        if group in seen:
            continue
        seen.add(group)
        out.append((k, v))
    return out[:6]

def _json_section(folder: Path) -> Section | None:
    summary, detail, total = [], [], 0
    for file in sorted(folder.glob("*.json")):
        try:
            text = file.read_text(encoding="utf-8-sig", errors="replace")
            values = list(_flatten(json.loads(TRAILING_COMMA.sub(r"\1", text))))
        except (ValueError, OSError) as exc:
            summary.append(f"{file.name}: gagal dibaca ({str(exc)[:60]})")
            continue
        total += len(values)
        keyed = _useful(values)
        line = f"{file.name}: {len(values)} nilai"
        if keyed:
            line += "; berbau trainer: " + ", ".join(f"{k}={v}" for k, v in keyed[:6])
        summary.append(line)
        detail += [f"== {file.name} =="] + [f"{k} = {v}" for k, v in values]
    if not summary:
        return None
    return Section(
        "Data game",
        headline=f"{total} nilai aturan game dari file JSON",
        summary=summary,
        detail=detail[:MAX_DETAIL],
        source="berkas .json di folder game, dibaca dengan toleransi koma di ujung",
        limit="ini nilai dasar aturan game, bukan nilai yang sedang berjalan (uang, HP milik pemain)",
        finding="pengamatan",
    )


def run(path: Path, report: Report) -> None:
    data_win = path.parent / "data.win"
    if not data_win.is_file():
        return
    report.sections.append(_game_section(data_win))
    data = _json_section(path.parent)
    if data:
        report.sections.append(data)