"""Read runtime.log from the RevengineLogger BepInEx plugin: money changes, marks, HP changes."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "runtime"

HEADER = "# revengine runtime log"
LINE = re.compile(r"^(\d{2})[.:](\d{2})[.:](\d{2}) \| (.*)$")  # clock separator is '.' or ':' (Windows culture)
CHANGE = re.compile(r"^(-?\d+(?:\.\d+)?) -> (-?\d+(?:\.\d+)?)")
SHOWN = 10


@dataclass
class Money:
    sec: int
    value: int
    kind: str
    total: int | None
    count: int
    raw: str


@dataclass
class Mark:
    sec: int
    number: int
    total: int | None
    raw: str


@dataclass
class Hp:
    sec: int
    target: str
    ident: str
    old: float
    new: float
    raw: str

    @property
    def delta(self) -> float:
        return self.new - self.old


@dataclass
class Watch:
    sec: int
    target: str
    count: int
    delta: float | None
    raw: str


@dataclass
class Log:
    header: str = ""
    hooks: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    currency: list[str] = field(default_factory=list)
    other: list[str] = field(default_factory=list)
    items: list[Money | Mark | Hp] = field(default_factory=list)


def available() -> bool:
    return True


def run(path: Path, report: Report) -> None:
    log = parse(path.read_text(encoding="utf-8-sig", errors="replace").splitlines())
    sections = [_session(log), _money_section(log), _marks_section(log), _hp_section(log), _watch_section(log)]
    report.sections += [s for s in sections if s]


def parse(lines: list[str]) -> Log:
    log = Log()
    for raw in lines:
        raw = raw.strip()
        if raw.startswith(HEADER):
            log.header = raw[len(HEADER) :].strip()
            continue
        match = LINE.match(raw)
        if not match:
            continue
        h, m, s, rest = match.groups()
        sec = int(h) * 3600 + int(m) * 60 + int(s)
        parts = [p.strip() for p in rest.split(" | ")]
        tag = parts[0]
        try:
            if tag == "UANG":
                log.items.append(_money(sec, parts, raw))
            elif tag.startswith("TANDA"):
                log.items.append(Mark(sec, int(tag.split()[1]), _total(parts), raw))
            elif tag == "HP":
                log.items.append(_hp(sec, parts, raw))
            elif tag == "PANTAU":
                log.items.append(_watch(sec, parts, raw))
            elif tag in ("OK", "ERROR"):
                log.hooks.append(f"{tag}: {' | '.join(parts[1:])}")
            elif tag == "CATATAN":
                log.notes.append(" | ".join(parts[1:]))
            elif tag == "MATA UANG":
                log.currency.append(" | ".join(parts[1:]))
            else:
                log.other.append(raw)
        except (ValueError, IndexError, AttributeError):
            log.other.append(raw)
    return log


def _total(parts: list[str]) -> int | None:
    for p in parts:
        if p.startswith("total="):
            try:
                return int(p[6:])
            except ValueError:
                return None
    return None


def _money(sec: int, parts: list[str], raw: str) -> Money:
    kind, count = "?", 1
    for p in parts[2:]:
        if p.startswith("jenis="):
            kind = p[6:]
        elif p.endswith(" transaksi"):
            count = int(p.split()[0])
    return Money(sec, int(parts[1]), kind, _total(parts), count, raw)


def _hp(sec: int, parts: list[str], raw: str) -> Hp:
    old, new = CHANGE.match(parts[3]).groups()
    return Hp(sec, parts[1], parts[2].removeprefix("id="), float(old), float(new), raw)


def _watch(sec: int, parts: list[str], raw: str) -> Watch:
    delta = None
    for p in parts[3:]:
        if p.startswith("selisih "):
            delta = float(p[8:])
    return Watch(sec, parts[1], int(parts[2].split()[0]), delta, raw)


def _clock(sec: int) -> str:
    return f"{sec // 3600 % 24:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"


def _s(n: int) -> str:
    return f"{n:+,}"


def _f(x: float) -> str:
    return "0" if abs(x) < 0.005 else f"{x:,.2f}".rstrip("0").rstrip(".")


def _fs(x: float) -> str:
    return ("+" if x > 0.005 else "") + _f(x)


def _amount(total: int | None) -> str:
    return "?" if total is None else f"{total:,}"


def _session(log: Log) -> Section:
    items = log.items
    money = [i for i in items if isinstance(i, Money)]
    marks = [i for i in items if isinstance(i, Mark)]
    hp = [i for i in items if isinstance(i, Hp)]
    summary = [f"Dibuat: {log.header}" if log.header else "Header catatan tidak ditemukan"]
    summary.append(f"{len(money)} baris uang, {len(marks)} tanda, {len(hp)} baris HP")
    if items:
        span = (items[-1].sec - items[0].sec) % 86400
        summary.append(
            f"Rentang: {_clock(items[0].sec)} sampai {_clock(items[-1].sec)} ({span // 60} menit {span % 60} detik)"
        )
    summary += [f"Pengait {h}" for h in log.hooks]
    summary += [f"Catatan plugin: {n}" for n in log.notes]
    if log.other:
        summary.append(f"{len(log.other)} baris tidak dikenali, contoh: {log.other[0]}")
    failed = sum(h.startswith("ERROR") for h in log.hooks)
    headline = f"{len(money)} baris uang, {len(marks)} tanda, {len(hp)} baris HP"
    if failed:
        headline += f"; {failed} pengait gagal"
    return Section(
        "Sesi",
        headline=headline,
        summary=summary,
        source="header dan baris OK/ERROR/CATATAN di runtime.log",
        limit="log terpotong di 5000 baris per sesi; baris yang tidak dikenali hanya dihitung",
        finding="pengamatan",
    )


def _jumps(log: Log) -> list[tuple[int, int]]:
    """Moments where the money total changed without a matching AddMoney record."""
    jumps: list[tuple[int, int]] = []
    last: int | None = None
    for item in log.items:
        if isinstance(item, Money):
            if item.total is not None:
                if last is not None and last + item.value != item.total:
                    jumps.append((item.sec, item.total - (last + item.value)))
                last = item.total
            elif last is not None:
                last += item.value
        elif isinstance(item, Mark) and item.total is not None:
            if last is not None and last != item.total:
                jumps.append((item.sec, item.total - last))
            last = item.total
    return jumps


def _scores(log: Log) -> dict[str, list[int]]:
    """Per-name [events, total] from MATA UANG lines (new batched format and old one-per-event format)."""
    rows: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for text in log.currency:
        try:
            if " | " in text:
                name, amount, count = text.split(" | ")[:3]
                rows[name][0] += int(count.split()[0])
                rows[name][1] += int(amount)
            else:
                name, amount = text.split(", ")[:2]
                rows[name][0] += 1
                rows[name][1] += int(float(amount))
        except (ValueError, IndexError):
            rows[text][0] += 1
    return rows


def _money_section(log: Log) -> Section | None:
    money = [i for i in log.items if isinstance(i, Money)]
    if not money and not log.currency:
        return None
    rows: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])  # in, out, transactions, zero-valued
    for m in money:
        row = rows[m.kind]
        row[0] += max(m.value, 0)
        row[1] += min(m.value, 0)
        row[2] += m.count
        row[3] += m.count if m.value == 0 else 0
    total_in = sum(r[0] for r in rows.values())
    total_out = sum(r[1] for r in rows.values())
    order = sorted(rows.items(), key=lambda kv: -(kv[1][0] - kv[1][1]))

    summary = [f"Masuk {_s(total_in)}, keluar {_s(total_out)}, bersih {_s(total_in + total_out)}"]
    start = money[0].total - money[0].value if money and money[0].total is not None else None
    end = next((m.total for m in reversed(money) if m.total is not None), None)
    if start is not None and end is not None:
        summary.append(f"Uang awal (dihitung) {start:,}, uang akhir {end:,}")
    for kind, (inn, out, n, zero) in order:
        note = f", {zero} bernilai 0" if zero else ""
        summary.append(f"{kind}: masuk {_s(inn)}, keluar {_s(out)}, {n} transaksi{note}")

    jumps = _jumps(log)
    if jumps:
        shown = "; ".join(f"{_clock(s)} {_s(d)}" for s, d in jumps[:5])
        summary.append(
            f"{len(jumps)} kali total uang berubah tanpa tercatat lewat AddMoney ({shown}). "
            "Bisa karena simpan/muat game atau jalur lain; ini petunjuk, bukan bukti"
        )
    elif money:
        summary.append("Semua perubahan total cocok dengan catatan AddMoney")
    scores = sorted(_scores(log).items(), key=lambda kv: -kv[1][0])
    for name, (events, amount) in scores[:SHOWN]:
        summary.append(f"Mata uang lain {name}: {events} kejadian, total {_s(amount)}")

    headline = f"{len(money)} baris uang, masuk {_s(total_in)}, keluar {_s(total_out)}"
    detail = [m.raw for m in money] + [f"MATA UANG | {c}" for c in log.currency]
    return Section(
        "Uang",
        headline=headline,
        summary=summary,
        detail=detail,
        source="baris UANG dan MATA UANG di runtime.log (hook AddMoney dan ModifyCurrency)",
        limit="Sales, Tuition, Recycle, dan skor digabung per 5 detik, jadi nilai per transaksi tidak terlihat; perubahan lewat jalur lain tidak tercatat",
        finding="turunan",
    )


def _interval(a: Mark, b: Mark, between: list) -> str:
    span = (b.sec - a.sec) % 86400
    by_kind: Counter = Counter()
    count: Counter = Counter()
    for m in between:
        if isinstance(m, Money):
            by_kind[m.kind] += m.value
            count[m.kind] += m.count
    if a.total is not None and b.total is not None:
        head = f"uang {_amount(a.total)} -> {_amount(b.total)} ({_s(b.total - a.total)})"
    else:
        head = f"uang {_s(sum(by_kind.values()))} (dari catatan)"
    top = sorted(by_kind, key=lambda k: -abs(by_kind[k]))[:4]
    text = f"TANDA {a.number} -> {b.number} ({_clock(a.sec)} - {_clock(b.sec)}, {span} detik): {head}"
    if top:
        text += "; " + ", ".join(f"{k} {_s(by_kind[k])} ({count[k]}x)" for k in top)
    watch = [i for i in between if isinstance(i, Watch)]
    for target in sorted({w.target for w in watch}):
        rows = [w for w in watch if w.target == target]
        deltas = [w.delta for w in rows if w.delta is not None]
        extra = f", selisih {_fs(sum(deltas))}" if deltas else ""
        text += f"; {target}: {sum(w.count for w in rows)} kejadian{extra}"
    hp = [i for i in between if isinstance(i, Hp)]
    for target in sorted({h.target for h in hp}):
        rows = [h for h in hp if h.target == target]
        text += f"; HP {target}: {len(rows)} perubahan, bersih {_fs(sum(h.delta for h in rows))}"
    return text


def _marks_section(log: Log) -> Section:
    items = log.items
    marks = [i for i in items if isinstance(i, Mark)]
    if not marks:
        hint = "Belum ada tanda. Di game, tahan Ctrl+Shift lalu tekan M sebelum dan sesudah aksi yang mau dipelajari"
        return Section("Tanda", headline="Belum ada tanda (Ctrl+Shift+M)", summary=[hint], finding="pengamatan")
    index = [n for n, i in enumerate(items) if isinstance(i, Mark)]
    lines = [_interval(items[a], items[b], items[a + 1 : b]) for a, b in zip(index, index[1:])]
    detail = [f"TANDA {m.number} jam {_clock(m.sec)}: total uang {_amount(m.total)}" for m in marks] + [""] + lines
    summary = lines[:SHOWN] or ["Baru satu tanda; butuh minimal dua tanda untuk membandingkan"]
    if len(lines) > SHOWN:
        summary.append(f"... {len(lines) - SHOWN} selang lagi ada di detail")
    return Section(
        "Tanda",
        headline=f"{len(marks)} tanda, {len(lines)} selang untuk dibandingkan",
        source="baris TANDA di runtime.log dan semua kejadian di antara dua tanda",
        limit="selang hanya sebaik waktu penekanan tombol; kejadian di luar target plugin tidak terlihat",
        finding="turunan",
        summary=summary,
        detail=detail,
    )


def _watch_section(log: Log) -> Section | None:
    watch = [i for i in log.items if isinstance(i, Watch)]
    if not watch:
        return None
    rows: dict[str, list] = defaultdict(lambda: [0, 0.0, False])  # events, net, has numeric
    for w in watch:
        row = rows[w.target]
        row[0] += w.count
        if w.delta is not None:
            row[1] += w.delta
            row[2] = True
    order = sorted(rows.items(), key=lambda kv: -kv[1][0])
    summary = []
    for target, (events, net, numeric) in order[:SHOWN]:
        extra = f", selisih {_fs(net)}" if numeric else ""
        summary.append(f"{target}: {events} kejadian{extra}")
    if len(order) > SHOWN:
        summary.append(f"... {len(order) - SHOWN} target lagi ada di detail")
    summary.append("selisih = jumlah angka (argumen pertama untuk method, nilai baru dikurangi lama untuk properti)")
    headline = f"{len(order)} target dipantau, {sum(r[0] for r in rows.values())} kejadian"
    return Section(
        "Pantauan",
        headline=headline,
        summary=summary,
        detail=[w.raw for w in watch],
        source="baris PANTAU di runtime.log (target dari revengine.targets.txt)",
        limit="hanya target yang diaktifkan; selisih adalah jumlah angka yang tercatat, bukan nilai absolut di game",
        finding="turunan",
    )


def _hp_section(log: Log) -> Section | None:
    hp = [i for i in log.items if isinstance(i, Hp)]
    if not hp:
        if not any("HP" in h for h in log.hooks):
            return None
        note = "Pengait HP terpasang tapi tidak ada perubahan HP selama sesi"
        return Section("HP", headline=note, summary=[note], finding="pengamatan")
    summary = []
    for target in sorted({h.target for h in hp}):
        rows = [h for h in hp if h.target == target]
        down = sum(h.delta for h in rows if h.delta < 0)
        up = sum(h.delta for h in rows if h.delta > 0)
        worst = min([h.delta for h in rows] + [0.0])
        ids = Counter(h.ident for h in rows)
        summary.append(
            f"{target}: {len(rows)} perubahan pada {len(ids)} objek, turun total {_fs(down)}, "
            f"naik total {_fs(up)}, penurunan terbesar {_fs(worst)}"
        )
        summary.append("  paling sering berubah: " + ", ".join(f"id={i} ({n}x)" for i, n in ids.most_common(5)))
    summary.append("id = nomor pengenal objek selama game berjalan, bukan nama karakter/perabot")
    return Section(
        "HP",
        headline=f"{len(hp)} perubahan HP tercatat",
        summary=summary,
        detail=[h.raw for h in hp],
        source="baris HP di runtime.log",
        limit="id adalah nomor sementara selama game berjalan; pengisian awal dilewati dan ada batas 150 baris per jenis",
        finding="turunan",
    )