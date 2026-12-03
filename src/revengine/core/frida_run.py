"""Observe a running process with Frida: attach, run one read-only script for a few seconds, save the result as a report."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from revengine.core.detect import Kind
from revengine.core.report import Report, Section

MAX_MESSAGES = 500
MAX_CHARS = 300
MAX_DISTINCT = 2000
MAX_SECONDS = 60

MODULES_JS = """
const mods = Process.enumerateModules();
send({kind: 'modules', count: mods.length});
mods.slice(0, 300).forEach(m => send({kind: 'module', name: m.name, base: m.base.toString(), size: m.size}));
"""

TRACE_JS = """
const mod = Process.getModuleByName(%(module)s);
const symbol = %(symbol)s;
const at = symbol === null ? mod.base.add(%(offset)d) : mod.getExportByName(symbol);
Interceptor.attach(at, {
  onEnter(args) { this.a = [0, 1, 2, 3].map(i => args[i].toString()); },
  onLeave(ret) { send({kind: 'call', args: this.a, ret: ret.toString()}); }
});
send({kind: 'hooked', module: mod.name, at: at.toString()});
"""


def script_for(kind: str, module: str = "", target: str = "") -> str:
    if kind == "modules":
        return MODULES_JS
    if kind != "trace":
        raise ValueError("kind must be 'modules' or 'trace'")
    module, target = module.strip(), target.strip()
    if not module or not target:
        raise ValueError("trace needs a module name and a target (export name or hex offset such as 0x1A2B0)")
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", target):
        symbol, offset = None, int(target, 16)
    elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_@?$.]*", target):
        symbol, offset = target, 0
    else:
        raise ValueError(f"Cannot read target '{target}': use an export name or a hex offset")
    return TRACE_JS % {"module": json.dumps(module), "symbol": json.dumps(symbol), "offset": offset}


WATCH_JS = """
const target = ptr(%(address)s);
const size = %(size)d;
const chains = {};
const watched = [];
let total = 0, failed = 0;
function rel(a) { const m = Process.findModuleByAddress(a); return m ? m.name + '+0x' + a.sub(m.base).toString(16) : a.toString(); }
function hex(n) {
  try {
    const b = new Uint8Array(target.readByteArray(n));
    let s = '';
    for (let i = 0; i < b.length; i++) s += ('0' + b[i].toString(16)).slice(-2);
    return s;
  } catch (e) { return '?'; }
}
const before = hex(size);
Process.setExceptionHandler(function (details) {
  if (details.type === 'single-step' || details.type === 'breakpoint') {
    total++;
    let key = '?';
    try { key = Thread.backtrace(details.context, Backtracer.ACCURATE).slice(0, 8).map(rel).join(' < '); } catch (e) {}
    chains[key] = (chains[key] || 0) + 1;
    return true;
  }
  return false;
});
Process.enumerateThreads().forEach(function (t) {
  try { t.setHardwareWatchpoint(0, target, size, 'w'); watched.push(t); } catch (e) { failed++; }
});
send({kind: 'info', alamat: target.toString(), thread_terpasang: watched.length, thread_gagal: failed, nilai_awal_hex: before});
setTimeout(function () {
  watched.forEach(function (t) { try { t.unsetHardwareWatchpoint(0); } catch (e) {} });
  send({kind: 'ringkasan', tulisan: total, rantai_berbeda: Object.keys(chains).length, nilai_akhir_hex: hex(size)});
  Object.keys(chains).sort(function (a, b) { return chains[b] - chains[a]; }).slice(0, 12).forEach(function (k) {
    send({kind: 'rantai', jumlah: chains[k], dari: k});
  });
}, %(ms)d);
"""


def watch_script(address: str, size: int = 8, seconds: float = 5) -> str:
    """Template: record which code writes to one memory address (hardware watchpoint, observation only)."""
    address = address.strip()
    if not re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", address):
        raise ValueError("Alamat harus berupa angka heks, contoh 0x23C520B6600")
    if size not in (1, 2, 4, 8):
        raise ValueError("Ukuran harus 1, 2, 4, atau 8 byte")
    ms = max(300, int(float(seconds) * 1000) - 700)
    return WATCH_JS % {"address": json.dumps(address), "size": size, "ms": ms}


BLOCKED_JS = re.compile(
    r"Interceptor\s*\.\s*(replace|revert|flush)|Memory\s*\.\s*(patch|protect|alloc\w*|copy)"
    r"|\.\s*write\w*\s*\(|NativeFunction|NativeCallback|\.\s*writeBytes"
)


def script_from_file(path: str) -> str:
    """Read a user-made Frida script. Refuses scripts that can change the process (revengine only observes)."""
    file = Path(path.strip().strip('"'))
    if not file.is_file():
        raise ValueError(f"File skrip tidak ditemukan: {file}")
    js = file.read_text(encoding="utf-8-sig")
    hit = BLOCKED_JS.search(js)
    if hit:
        raise ValueError(f"Skrip ditolak: memuat '{hit.group(0).strip()}' yang bisa mengubah proses. revengine hanya mengamati.")
    return js


class Collector:
    """Receives Frida messages: keeps a capped list, counts every call, remembers what it dropped."""

    def __init__(self, max_messages: int = MAX_MESSAGES, max_chars: int = MAX_CHARS) -> None:
        self.max_messages, self.max_chars = max_messages, max_chars
        self.rows: list[str] = []
        self.errors: list[str] = []
        self.rets: Counter = Counter()
        self.total = self.dropped = self.cut = self.calls = 0

    def add(self, message: dict) -> None:
        self.total += 1
        if message.get("type") == "error":
            self.errors.append(str(message.get("description", message))[: self.max_chars])
            return
        payload = message.get("payload")
        if isinstance(payload, dict) and payload.get("kind") == "call":
            self.calls += 1
            ret = str(payload.get("ret"))
            if ret in self.rets or len(self.rets) < MAX_DISTINCT:
                self.rets[ret] += 1
        if len(self.rows) >= self.max_messages:
            self.dropped += 1
            return
        text = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
        if len(text) > self.max_chars:
            text, self.cut = text[: self.max_chars], self.cut + 1
        self.rows.append(text)

    def call_summary(self) -> list[str]:
        if not self.calls:
            return []

        def show(value: str) -> str:
            try:
                return f"{value} ({int(value, 16)})"
            except ValueError:
                return value

        top = ", ".join(f"{show(v)} x{n}" for v, n in self.rets.most_common(10))
        return [f"Panggilan: {self.calls}", f"Nilai kembali, 10 terbanyak: {top}"]

    def limit_notes(self) -> list[str]:
        notes = []
        if self.dropped:
            notes.append(f"{self.dropped} pesan melewati batas {self.max_messages} dan tidak disimpan (hitungan panggilan tetap memakai semuanya)")
        if self.cut:
            notes.append(f"{self.cut} pesan dipotong menjadi {self.max_chars} karakter")
        if len(self.rets) >= MAX_DISTINCT:
            notes.append(f"nilai kembali baru tidak dihitung lagi setelah {MAX_DISTINCT} nilai berbeda")
        return notes


def _device():
    try:
        import frida
    except ImportError as exc:
        raise ValueError("Library frida belum terpasang di .venv: jalankan  .\\.venv\\Scripts\\python.exe -m pip install frida") from exc
    return frida, frida.get_local_device()


def list_processes(name_filter: str = "") -> list[str]:
    _, device = _device()
    needle = name_filter.strip().lower()
    rows = sorted(
        ((p.name, p.pid) for p in device.enumerate_processes() if needle in p.name.lower()),
        key=lambda r: (r[0].lower(), r[1]),
    )
    return [f"{pid}  {name}" for name, pid in rows] or ["Tidak ada proses yang cocok."]


def capture(process: str, js: str, label: str, seconds: float = 5, spawn: bool = False) -> Report:
    frida, device = _device()
    seconds = max(0.1, min(float(seconds), MAX_SECONDS))
    target = process.strip().strip('"')
    if spawn:
        if not Path(target).is_file():
            raise ValueError(f"File not found: {target}")
        proc = SimpleNamespace(name=Path(target).name, pid=None)
    else:
        found = [
            p for p in device.enumerate_processes()
            if (str(p.pid) == target if target.isdigit() else p.name.lower() == target.lower())
        ]
        if not found:
            raise ValueError(f"Process '{target}' not found. List them with the 'proses' command")
        if len(found) > 1:
            raise ValueError(f"More than one process matches '{target}': pids {', '.join(str(p.pid) for p in found)}. Use a pid")
        proc = found[0]
    box = Collector()
    state = {"detach": None, "early": None}
    session = script = None
    spawned = False
    started = time.monotonic()
    try:
        if spawn:
            proc.pid = device.spawn([target])
            spawned = True
        session = device.attach(proc.pid)
        session.on("detached", lambda reason, crash=None: state.update(detach=str(reason)))
        script = session.create_script(js)
        script.on("message", lambda message, data: box.add(message))
        script.load()
        if spawn:
            device.resume(proc.pid)
        try:
            while time.monotonic() - started < seconds and state["detach"] is None:
                time.sleep(0.1)
        except KeyboardInterrupt:
            pass
        state["early"] = state["detach"]
    except Exception as exc:
        raise ValueError(f"Frida could not attach or load the script: {exc}") from exc
    finally:
        for closer in (getattr(script, "unload", None), getattr(session, "detach", None)):
            if closer:
                try:
                    closer()
                except Exception:
                    pass
        if spawned:
            try:
                device.kill(proc.pid)
            except Exception:
                pass
    elapsed = time.monotonic() - started
    summary = [
        f"Proses: {proc.name} (pid {proc.pid})",
        f"Skrip: {label}, diamati {elapsed:.1f} detik dari {seconds:g} detik yang diminta",
        f"Pesan: {box.total} diterima, {len(box.rows)} disimpan, {len(box.errors)} galat dari skrip",
        f"Terlepas sendiri sebelum waktu habis: {state['early'] or 'tidak'}",
        *box.call_summary(),
        *[f"Galat skrip: {e}" for e in box.errors[:5]],
    ]
    source = f"frida {frida.__version__}, perangkat lokal, proses {proc.name} (pid {proc.pid}), skrip {label}"
    limits = box.limit_notes() + [
        f"hanya pengamatan {seconds:g} detik: fungsi yang tidak terpanggil dalam waktu itu tidak muncul; tidak ada yang diubah di proses"
    ]
    sections = [Section(
        "Sesi Frida", summary=summary, headline=f"{proc.name}: {box.total} pesan, {box.calls} panggilan tercatat",
        source=source, limit="; ".join(limits), finding="pengamatan",
    )]
    if box.rows:
        sections.append(Section(
            "Pesan Frida", summary=box.rows[:15], detail=box.rows, headline=f"{len(box.rows)} pesan dari skrip",
            source=source, limit="isi pesan dikirim skrip; arti tiap nilai (HP, uang, dan lain-lain) harus ditafsirkan sendiri",
            finding="pengamatan",
        ))
    sha = hashlib.sha256((str(time.time_ns()) + "\n".join(box.rows)).encode("utf-8")).hexdigest()
    name = re.sub(r"[^A-Za-z0-9._-]", "_", f"frida-{proc.name}")
    return Report(name, Kind.UNKNOWN, sum(len(r) for r in box.rows), sha, sections)