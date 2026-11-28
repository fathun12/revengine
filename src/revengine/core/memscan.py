"""Read-only memory value scanner (a basic Cheat Engine style search). Windows 64-bit only. Never writes to the target."""

from __future__ import annotations

import csv
import ctypes
import io
import struct
import subprocess
from ctypes import wintypes
from datetime import datetime

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
WRITABLE = 0x04 | 0x08 | 0x40 | 0x80  # READWRITE, WRITECOPY, EXECUTE_READWRITE, EXECUTE_WRITECOPY
CHUNK = 4 * 1024 * 1024
GROUP = 64 * 1024
MAX_CANDIDATES = 3_000_000
HISTORY_LIMIT = 1000

TYPES = {"int32": ("<i", 4), "float32": ("<f", 4), "int64": ("<q", 8), "double": ("<d", 8)}


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),
        ("RegionSize", ctypes.c_uint64),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


def _api():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.OpenProcess.restype = ctypes.c_void_p
    k.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
    k.VirtualQueryEx.restype = ctypes.c_size_t
    k.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k.ReadProcessMemory.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    return k


def list_processes(name_filter: str = "") -> list[tuple[str, int, int]]:
    """(name, pid, memory KB) of running processes matching the filter, biggest first."""
    out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, errors="replace").stdout
    rows = []
    for cols in csv.reader(io.StringIO(out)):
        if len(cols) < 5:
            continue
        digits = "".join(c for c in cols[4] if c.isdigit())
        if name_filter.lower() in cols[0].lower():
            rows.append((cols[0], int(cols[1]), int(digits or 0)))
    return sorted(rows, key=lambda r: -r[2])[:15]


class Scanner:
    def __init__(self, pid: int, name: str, kind: str):
        self.name, self.pid, self.kind = name, pid, kind
        self.fmt, self.width = TYPES[kind]
        self._k = _api()
        self._h = self._k.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not self._h:
            raise OSError(f"Tidak bisa membuka proses (kode {ctypes.get_last_error()}). Coba jalankan terminal sebagai Administrator.")
        self.addrs: list[int] = []
        self.vals: list = []
        self.log: list[str] = []
        self.history: dict[int, list] = {}

    def close(self) -> None:
        if self._h:
            self._k.CloseHandle(self._h)
            self._h = None

    def _read(self, addr: int, size: int) -> bytes | None:
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t(0)
        if not self._k.ReadProcessMemory(self._h, addr, buf, size, ctypes.byref(got)) or got.value != size:
            return None
        return buf.raw

    def _regions(self):
        addr, mbi = 0, MBI()
        while self._k.VirtualQueryEx(self._h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
            if mbi.State == MEM_COMMIT and mbi.Protect & WRITABLE and not mbi.Protect & PAGE_GUARD:
                yield mbi.BaseAddress, mbi.RegionSize
            nxt = mbi.BaseAddress + mbi.RegionSize
            if nxt <= addr:
                break
            addr = nxt

    def first(self, value: float) -> int:
        needle = struct.pack(self.fmt, value)
        self.addrs, self.history = [], {}
        for base, size in self._regions():
            off = 0
            while off < size:
                n = min(CHUNK, size - off)
                buf = self._read(base + off, n)
                if buf:
                    pos = buf.find(needle)
                    while pos != -1:
                        if (base + off + pos) % self.width == 0:
                            self.addrs.append(base + off + pos)
                        pos = buf.find(needle, pos + 1)
                off += n
                if len(self.addrs) >= MAX_CANDIDATES:
                    break
            if len(self.addrs) >= MAX_CANDIDATES:
                break
        self.vals = [value] * len(self.addrs)
        self.log.append(f"Pindai awal nilai {value}: {len(self.addrs)} alamat")
        return len(self.addrs)

    def _keep(self, mode: str, old, cur, target) -> bool:
        if mode == "exact":
            return abs(cur - target) < 0.01 if "float" in self.kind or self.kind == "double" else cur == target
        if mode == "changed":
            return cur != old
        if mode == "same":
            return cur == old
        if mode == "up":
            return cur > old
        return cur < old  # "down"

    def next(self, mode: str, target=None) -> int:
        a, n = self.addrs, len(self.addrs)
        new_a, new_v, old_v = [], [], []
        i = 0
        while i < n:
            start, j = a[i], i
            while j + 1 < n and a[j + 1] + self.width - start <= GROUP:
                j += 1
            buf = self._read(start, a[j] + self.width - start)
            if buf:
                for k in range(i, j + 1):
                    cur = struct.unpack_from(self.fmt, buf, a[k] - start)[0]
                    if self._keep(mode, self.vals[k], cur, target):
                        new_a.append(a[k])
                        new_v.append(cur)
                        old_v.append(self.vals[k])
            i = j + 1
        if len(new_a) <= HISTORY_LIMIT:
            for x, o, c in zip(new_a, old_v, new_v):
                self.history.setdefault(x, [o]).append(c)
        label = {"exact": f"berubah jadi {target}", "changed": "berubah (apa saja)", "same": "tidak berubah", "up": "naik", "down": "turun"}[mode]
        self.addrs, self.vals = new_a, new_v
        self.log.append(f"Saring nilai {label}: {len(new_a)} alamat")
        return len(new_a)


def report_text(sc: Scanner) -> str:
    out = [
        f"# Laporan cari nilai di memori: {sc.name} (PID {sc.pid})",
        f"- Waktu: {datetime.now():%Y-%m-%d %H:%M:%S}",
        f"- Tipe angka: {sc.kind}",
        "",
        "## Langkah pencarian",
        *[f"- {line}" for line in sc.log],
        "",
        f"## Alamat tersisa ({len(sc.addrs)})",
    ]
    for a, v in list(zip(sc.addrs, sc.vals))[:30]:
        hist = " -> ".join(f"{x:g}" for x in sc.history.get(a, [])) or "(riwayat tidak disimpan)"
        out.append(f"- 0x{a:X}: nilai sekarang {v:g}; riwayat {hist}")
    if len(sc.addrs) > 30:
        out.append(f"- ... {len(sc.addrs) - 30} alamat lagi tidak ditampilkan")
    out += [
        "",
        "- Bukti: dibaca langsung dari memori proses lewat ReadProcessMemory (hanya membaca), area memori yang bisa ditulis",
        "- Batasan: alamat berubah setiap game dibuka ulang, jadi trainer butuh pola byte atau pointer, bukan alamat ini; "
        "angka di layar bisa berbeda dari angka asli di memori (dibulatkan, diacak, atau disimpan dobel); "
        "tipe desimal hanya cocok kalau nilainya persis sama; pemindaian dibatasi 3 juta alamat",
    ]
    return "\n".join(out) + "\n"