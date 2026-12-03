"""Find the web assets (HTML/JS/CSS) embedded in a Tauri app .exe and extract them."""

from __future__ import annotations

import importlib.util
import re
import struct
from collections import Counter
from pathlib import Path, PurePosixPath

import pefile

from revengine.core.report import Report, Section

NAME = "tauri"
MAX_SCAN = 64 * 1024 * 1024
MAX_NAME = 256
MAX_ASSET = 50 * 1024 * 1024
MAX_DETAIL = 20000
EXEC_FLAG = 0x20000000
TEXT = {".html", ".js", ".mjs", ".css", ".json"}
NOISE_HOSTS = {"www.w3.org", "www.apache.org", "schemas.microsoft.com"}
INVOKE = re.compile(r"invoke\(\s*[\"']([\w:|/-]+)[\"']")
URL = re.compile(r"https?://[^\s\"'<>\\)]+")


def available() -> bool:
    return importlib.util.find_spec("brotli") is not None


def find_assets(data: bytes, ranges: list[tuple[int, int]], base: int, size: int, to_offset) -> tuple[dict, int]:
    """Scan for (name ptr, name len, data ptr, data len) records whose data is Brotli-compressed.

    Returns (name -> decompressed bytes, number of matching records that could not be opened).
    """
    import brotli

    assets: dict[str, bytes] = {}
    failed = 0
    for start, end in ranges:
        for off in range(start, min(end, len(data)) - 31, 8):
            ptr, name_len, data_ptr, data_len = struct.unpack_from("<4Q", data, off)
            if not (
                base <= ptr < base + size
                and 2 <= name_len <= MAX_NAME
                and data_ptr == ptr + name_len
                and 0 < data_len <= MAX_ASSET
            ):
                continue
            try:
                at = to_offset(ptr)
                name = data[at : at + name_len].decode("ascii")
            except Exception:
                continue
            body = data[at + name_len : at + name_len + data_len]
            if not name.isprintable() or len(body) != data_len:
                continue
            try:
                assets.setdefault(name, brotli.decompress(body))
            except brotli.error:
                if not body[:16].isascii():
                    failed += 1
    return assets, failed


def _safe(out: Path, name: str) -> Path | None:
    parts = [p for p in name.replace("\\", "/").split("/") if p]
    if not parts or ".." in parts:
        return None
    return out.joinpath(*parts)


def run(path: Path, report: Report) -> None:
    data = path.read_bytes()
    if not re.search(rb"(?i)(?<![a-z])tauri", data):
        return
    pe = pefile.PE(data=data, fast_load=True)
    try:
        base = pe.OPTIONAL_HEADER.ImageBase
        ranges = [
            (s.PointerToRawData, s.PointerToRawData + min(s.SizeOfRawData, MAX_SCAN))
            for s in pe.sections
            if not s.Characteristics & EXEC_FLAG
        ]
        assets, failed = find_assets(
            data, ranges, base, pe.OPTIONAL_HEADER.SizeOfImage, lambda va: pe.get_offset_from_rva(va - base)
        )
    finally:
        pe.close()

    if not assets:
        note = "Penanda Tauri ditemukan, tapi aset web tidak terbaca (format penyimpanan mungkin berbeda)"
        report.sections.append(Section("Tauri", headline=note, summary=[note], finding="tidak diketahui"))
        return

    out = (report.workdir or path.parent) / "tauri" / "web"
    written = 0
    for name, content in assets.items():
        target = _safe(out, name)
        if target is None:
            continue
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            written += 1
        except OSError:
            continue

    commands: dict[str, None] = {}
    urls: dict[str, None] = {}
    global_api = False
    for name, content in assets.items():
        if PurePosixPath(name).suffix.lower() not in TEXT:
            continue
        text = content.decode("utf-8", "ignore")
        global_api = global_api or "__TAURI__" in text
        commands.update(dict.fromkeys(INVOKE.findall(text)))
        for url in URL.findall(text):
            host = re.match(r"https?://([^/:?#]+)", url)
            if host and "." in host.group(1) and host.group(1).lower() not in NOISE_HOSTS:
                urls[url.rstrip(".,;")[:100]] = None

    contract = _contract(assets)
    if contract:
        report.sections.append(contract)
    pages = [n for n in assets if n.lower().endswith(".html")]
    kinds = Counter(PurePosixPath(n).suffix.lower().lstrip(".") or "(tanpa)" for n in assets)
    total = sum(len(c) for c in assets.values())
    summary = [
        f"{len(assets)} berkas web ditemukan di dalam .exe ({total:,} byte setelah dibuka), {written} diekstrak",
        "Jenis: " + ", ".join(f"{k} {n}" for k, n in kinds.most_common()),
        f"Halaman HTML ({len(pages)}): " + ", ".join(pages[:10]),
        f"Diekstrak ke: {out}",
    ]
    if commands:
        summary.append(
            f"Perintah Rust yang dipanggil dari tampilan, invoke ({len(commands)}): " + ", ".join(list(commands))
        )
    if global_api:
        summary.append("Tampilan memakai window.__TAURI__ (withGlobalTauri aktif)")
    if urls:
        summary.append(f"URL di kode tampilan ({len(urls)}): " + " | ".join(list(urls)[:6]))
    if failed:
        summary.append(f"{failed} entri cocok polanya tapi isinya tidak bisa dibuka (mungkin tidak terkompres Brotli)")

    detail = [f"{len(c):>9,} {n}" for n, c in assets.items()][:MAX_DETAIL]
    headline = f"Tauri: {len(assets)} berkas web tertanam ({len(pages)} halaman, {len(commands)} perintah invoke)"
    report.sections.append(
        Section(
            "Tauri",
            headline=headline,
            summary=summary,
            detail=detail,
            source="rekaman aset (alamat nama, panjang, alamat isi, panjang) di bagian data .exe; isi dibuka dengan Brotli",
            limit="hanya aset yang formatnya cocok dengan pola ini; perintah invoke dicari dengan regex, jadi yang dibangun dinamis tidak terlihat",
            finding="turunan",
        )
    )


CALL = re.compile(r"invoke\(\s*[\"']([\w:|/-]+)[\"']\s*(?:,\s*\{([^}]*)\})?")
ARG_KEYS = re.compile(r"(?:^|,)\s*(\w+)\s*(?=:|,|$)")


def _contract(assets: dict[str, bytes]) -> Section | None:
    """Per invoke command: arguments sent, whether data comes back, and which files call it."""
    found: dict[str, dict] = {}
    for name, content in assets.items():
        if PurePosixPath(name).suffix.lower() not in TEXT:
            continue
        text = content.decode("utf-8", "ignore")
        for m in CALL.finditer(text):
            before = text[max(0, m.start() - 30) : m.start()]
            after = text[m.end() : m.end() + 30]
            row = found.setdefault(m.group(1), {"args": set(), "files": set(), "calls": 0, "returns": False})
            row["calls"] += 1
            row["files"].add(PurePosixPath(name).name)
            row["args"].update(ARG_KEYS.findall(m.group(2) or ""))
            if re.search(r"(await\s+|=\s*|\?\s*)$", before) or re.match(r"\s*\)\s*\.then", after):
                row["returns"] = True
    if not found:
        return None
    summary = []
    for cmd, row in sorted(found.items()):
        args = ", ".join(sorted(row["args"])) or "tanpa argumen"
        back = "hasilnya dipakai" if row["returns"] else "hasilnya tidak dipakai"
        summary.append(f"{cmd}({args}): {back}; {row['calls']}x dari {', '.join(sorted(row['files']))}")
    return Section(
        "Kontrak perintah",
        headline=f"{len(found)} perintah invoke: argumen yang dikirim dan apakah ada data kembali",
        summary=summary,
        source="panggilan invoke(...) di berkas JS/HTML yang diekstrak dari .exe",
        limit="dibaca dengan regex: argumen yang dibangun dinamis atau tipe datanya tidak terlihat; isi balasan dari sisi Rust harus dilihat di cara JS memakainya",
        finding="dugaan",
    )
