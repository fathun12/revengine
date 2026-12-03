"""Read an Apple .ips crash report: process, exception, termination, threads, frames, images. Pure Python, read-only; the crashed program is never run."""

from __future__ import annotations

import json
import posixpath
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "appleips"

LIMIT = "isi laporan adalah klaim yang direkam, tidak diverifikasi; simbol tidak diresolusi dan tidak digabung dengan Mach-O atau dSYM; hanya bug_type 309; pengurai disederhanakan dari implementasi REA, belum diuji laporan nyata"
MAX_BYTES = 16 << 20
MAX_THREADS = 4096
MAX_FRAMES = 65536
TOP_FRAMES = 15
CODES = {
    0x8BADF00D: "watchdog (0x8badf00d, aplikasi terlalu lama merespons)",
    0xDEAD10CC: "dead10cc (aplikasi menahan kunci berkas atau database saat ke latar belakang)",
    0xC00010FF: "thermal (0xc00010ff, perangkat terlalu panas)",
}


def available() -> bool:
    return True


def _s(v) -> str:
    return v if isinstance(v, str) else ""


def _i(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _l(v) -> list:
    return v if isinstance(v, list) else []


def _hex(v) -> str:
    return f"0x{v:x}" if v is not None and v >= 0 else str(v)


def _classify(exc: dict, term: dict) -> list[str]:
    out: list[str] = []
    code = _i(term.get("code"))
    if code in CODES:
        out.append(CODES[code])
    typ, sub = _s(exc.get("type")), _s(exc.get("subtype"))
    if typ == "EXC_GUARD":
        if "GUARD_TYPE_FD" in sub:
            out.append("guarded file descriptor (EXC_GUARD)")
        if "GUARD_TYPE_MACH_PORT" in sub:
            out.append("guarded mach port (EXC_GUARD)")
    if sub.endswith("(possible pointer authentication failure)"):
        out.append("kemungkinan kegagalan pointer authentication")
    reasons = [r for r in _l(term.get("reasons")) if isinstance(r, str)]
    if term.get("namespace") == "DYLD" and (term.get("indicator") == "Library missing" or any("Library not loaded" in r for r in reasons)):
        out.append("dyld: library yang dibutuhkan tidak ditemukan")
    return out


def _frame_line(n: int, frame: dict, images: list) -> str:
    idx = _i(frame.get("imageIndex"))
    img = _d(images[idx]) if idx is not None and 0 <= idx < len(images) else {}
    name = _s(img.get("name")) or posixpath.basename(_s(img.get("path"))) or (f"image {idx}" if idx is not None else "?")
    off = _i(frame.get("imageOffset"))
    base = _i(img.get("base"))
    text = f"#{n} {name}+{_hex(off) if off is not None else '?'}"
    sym = _s(frame.get("symbol"))
    if sym:
        loc = _i(frame.get("symbolLocation"))
        text += f" {sym}" + (f"+{loc}" if loc is not None else "")
    if base is not None and off is not None:
        text += f" (alamat runtime {_hex(base + off)})"
    return text


def _describe(meta: dict, body: dict, report: Report) -> None:
    proc = _s(body.get("procName")) or _s(meta.get("name")) or "?"
    summary = [f"Laporan crash Apple: {proc} (bundle {_s(meta.get('bundleID')) or '?'})"]
    for label, key in (("Waktu", "timestamp"), ("Versi OS", "os_version"), ("Incident", "incident_id"), ("Build", "build_version")):
        if _s(meta.get(key)):
            summary.append(f"{label}: {_s(meta.get(key))}")
    osv = body.get("osVersion")
    if isinstance(osv, dict):
        summary.append(f"OS (struktur): {_s(osv.get('train'))} build {_s(osv.get('build'))}")
    elif isinstance(osv, str):
        summary.append(f"OS: {osv}")
    summary.append(
        f"Proses: {proc} path {_s(body.get('procPath')) or '?'}, pid {_i(body.get('pid'))}, induk {_s(body.get('parentProc')) or '?'} (pid {_i(body.get('parentPid'))}), "
        f"CPU {_s(body.get('cpuType')) or '?'}, diterjemahkan Rosetta: {body.get('translated')}"
    )
    exc, term = _d(body.get("exception")), _d(body.get("termination"))
    if exc:
        summary.append(f"Exception: {_s(exc.get('type'))} sinyal {_s(exc.get('signal'))} {_s(exc.get('subtype'))} kode {_s(exc.get('codes'))}".rstrip())
    if term:
        code = _i(term.get("code"))
        summary.append(
            f"Termination: namespace {_s(term.get('namespace'))}, kode {_hex(code) if code is not None else '?'}, indikator {_s(term.get('indicator'))}"
            + (f", alasan: {'; '.join(r for r in _l(term.get('reasons')) if isinstance(r, str))}" if term.get("reasons") else "")
        )
    matches = _classify(exc, term)
    summary.append("Klasifikasi: " + ("; ".join(matches) if matches else "tidak ada kelas crash yang dikenali"))

    images = _l(body.get("usedImages"))
    threads = _l(body.get("threads"))
    notes: list[str] = []
    if len(threads) > MAX_THREADS:
        notes.append(f"thread dipotong di {MAX_THREADS}")
        threads = threads[:MAX_THREADS]
    faulting = _i(body.get("faultingThread"))
    summary.append(f"Thread: {len(threads)}, thread yang crash: {faulting if faulting is not None else '?'}; image: {len(images)}")
    detail: list[str] = []
    total = 0
    for t_index, thread in enumerate(threads):
        t = _d(thread)
        frames = _l(t.get("frames"))
        head = f"thread {t_index} id {_i(t.get('id'))} {_s(t.get('name'))} antrean {_s(t.get('queue'))}" + (" (memicu crash)" if t.get("triggered") is True else "")
        detail.append(head)
        for n, frame in enumerate(frames):
            total += 1
            if total > MAX_FRAMES:
                notes.append(f"frame dipotong di {MAX_FRAMES}")
                break
            detail.append("  " + _frame_line(n, _d(frame), images))
        if t_index == faulting:
            summary.append(f"Frame teratas thread {t_index}:")
            summary += [f"  {_frame_line(n, _d(f), images)}" for n, f in enumerate(frames[:TOP_FRAMES])]
            state = _d(t.get("threadState"))
            if state:
                summary.append(f"Register thread ini: flavor {_s(state.get('flavor')) or '?'}, {len(_l(state.get('x')))} register x")
        if total > MAX_FRAMES:
            break
    by_source: dict[str, int] = {}
    for img in images:
        by_source[_s(_d(img).get("source")) or "?"] = by_source.get(_s(_d(img).get("source")) or "?", 0) + 1
    if by_source:
        summary.append("Image menurut sumber (P=proses, S=shared cache, K=kernel): " + ", ".join(f"{k}={v}" for k, v in sorted(by_source.items())))
    for img in images[:200]:
        i = _d(img)
        detail.append(f"image {_s(i.get('source'))} {_s(i.get('arch'))} basis {_hex(_i(i.get('base')))} ukuran {_i(i.get('size'))} uuid {_s(i.get('uuid'))} {_s(i.get('path')) or _s(i.get('name'))}")
    summary += [f"Peringatan: {n}" for n in notes]
    report.sections.append(
        Section(
            "Crash Apple", headline=f"Crash Apple: {proc}" + (f", {matches[0]}" if matches else ""), summary=summary, detail=detail,
            source="laporan .ips: metadata baris pertama dan JSON badan crash", limit=LIMIT, finding="pengamatan",
        )
    )


def run(path: Path, report: Report) -> None:
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ValueError(f"berkas melewati batas {MAX_BYTES} byte")
        text = path.read_bytes().decode("utf-8-sig")
        first, _, rest = text.partition("\n")
        meta = json.loads(first)
        if not isinstance(meta, dict):
            raise ValueError("baris pertama bukan objek JSON")
        if meta.get("bug_type") != "309":
            report.sections.append(
                Section("Crash Apple", summary=[f"bug_type {meta.get('bug_type')!r} bukan laporan crash (309); tidak diurai"], source="metadata .ips", limit=LIMIT, finding="pengamatan")
            )
            return
        body = json.loads(rest)
        if not isinstance(body, dict):
            raise ValueError("badan crash bukan objek JSON")
        _describe(meta, body, report)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        report.sections.append(Section("Crash Apple", summary=[f"Gagal membaca: {exc}"], source="laporan .ips", limit=LIMIT, finding="tidak diketahui"))