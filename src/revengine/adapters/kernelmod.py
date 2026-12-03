"""Read a Linux kernel module (.ko): .modinfo fields and the kernel symbols it imports. Pure Python, read-only."""

from __future__ import annotations

import mmap
import struct
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "kernelmod"

LIMIT = "hanya header ELF, .modinfo, dan tabel simbol; kode modul tidak dibongkar; tidak membuktikan niat"
FIELDS = (
    ("license", "Lisensi"), ("author", "Penulis"), ("description", "Deskripsi"), ("version", "Versi"),
    ("srcversion", "srcversion"), ("vermagic", "vermagic"), ("depends", "Bergantung pada"), ("intree", "Dari pohon kernel"),
)
NOTABLE = {
    "kallsyms_lookup_name": "mencari alamat simbol kernel yang tidak diekspor",
    "register_kprobe": "memasang pengait (kprobe) pada fungsi kernel",
    "register_ftrace_function": "pengait lewat ftrace",
    "ftrace_set_filter_ip": "pengait lewat ftrace",
    "commit_creds": "mengubah kredensial proses (sering dipakai untuk naik ke root)",
    "prepare_kernel_cred": "membuat kredensial kernel (sering dipakai untuk naik ke root)",
    "call_usermodehelper": "menjalankan program di ruang pengguna dari kernel",
    "filp_open": "membuka berkas dari dalam kernel",
    "kernel_write": "menulis berkas dari dalam kernel",
    "set_memory_rw": "membuat memori kode bisa ditulis",
    "sys_call_table": "tabel system call",
    "nf_register_net_hook": "pengait paket jaringan (netfilter)",
    "register_chrdev": "membuat perangkat karakter",
    "misc_register": "membuat perangkat misc",
}


def available() -> bool:
    return True


def _cstr(blob: bytes, off: int) -> bytes:
    end = blob.find(b"\0", off)
    return blob[off : end if end >= 0 else len(blob)]


def _sections(d):
    if d[:4] != b"\x7fELF" or d[5] != 1 or d[4] not in (1, 2):
        return None
    is64 = d[4] == 2
    shoff = struct.unpack_from("<Q" if is64 else "<I", d, 0x28 if is64 else 0x20)[0]
    entsize, num, strndx = struct.unpack_from("<HHH", d, 0x3A if is64 else 0x2E)
    shfmt = "<IIQQQQIIQQ" if is64 else "<IIIIIIIIII"
    if num == 0 or num > 4096 or entsize < struct.calcsize(shfmt) or shoff + num * entsize > len(d) or strndx >= num:
        return None
    secs = [struct.unpack_from(shfmt, d, shoff + i * entsize) for i in range(num)]
    blob = bytes(d[secs[strndx][4] : secs[strndx][4] + secs[strndx][5]])
    return is64, secs, [_cstr(blob, s[0]).decode("latin-1") for s in secs]


def run(path: Path, report: Report) -> None:
    found = False
    try:
        if path.stat().st_size < 64:
            return
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            parsed = _sections(d)
            if not parsed:
                return
            is64, secs, names = parsed
            if ".modinfo" not in names:
                return
            found = True
            s = secs[names.index(".modinfo")]
            info = [e.decode("utf-8", "replace") for e in bytes(d[s[4] : s[4] + s[5]]).split(b"\0") if b"=" in e]
            und: list[str] = []
            for sym in secs:
                if sym[1] == 2 and sym[6] < len(secs):
                    st = secs[sym[6]]
                    strtab = bytes(d[st[4] : st[4] + st[5]])
                    esz = 24 if is64 else 16
                    for k in range(min(sym[5] // esz, 200000)):
                        o = sym[4] + k * esz
                        name_off = struct.unpack_from("<I", d, o)[0]
                        shndx = struct.unpack_from("<H", d, o + (6 if is64 else 14))[0]
                        if shndx == 0 and name_off:
                            und.append(_cstr(strtab, name_off).decode("utf-8", "replace"))
                    break
    except (OSError, ValueError, struct.error, IndexError) as exc:
        if found:
            report.sections.append(Section("Modul kernel", summary=[f"Gagal membaca: {exc}"], source=".modinfo dan tabel simbol ELF", limit=LIMIT, finding="tidak diketahui"))
        return
    und = list(dict.fromkeys(und))
    fields: dict[str, str] = {}
    parms: list[str] = []
    for e in info:
        k, v = e.split("=", 1)
        if k in ("parm", "parmtype"):
            parms.append(e)
        else:
            fields.setdefault(k, v)
    summary = [f"{label}: {fields[key]}" for key, label in FIELDS if key in fields]
    if parms:
        summary.append("Parameter: " + "; ".join(parms[:8]))
    summary.append(f"{len(und)} simbol diimpor dari kernel" + (": " + ", ".join(und[:15]) if und else ""))
    name = fields.get("name") or path.stem
    report.sections.append(
        Section(
            "Modul kernel", headline=f"Modul kernel Linux {name}: lisensi {fields.get('license', '?')}", summary=summary, detail=und,
            source=".modinfo dan tabel simbol ELF", limit=LIMIT, finding="pengamatan",
        )
    )
    hits = [n for n in und if n in NOTABLE]
    if hits:
        report.sections.append(
            Section(
                "API kernel mencolok", headline=f"{len(hits)} API kernel yang sering dipakai untuk pengait atau akses tingkat tinggi",
                summary=[f"{n}: {NOTABLE[n]}" for n in hits],
                source="simbol tak terdefinisi di tabel simbol ELF", limit="hanya cocok nama; banyak driver sah memakai API ini; tidak membuktikan niat jahat", finding="turunan",
            )
        )