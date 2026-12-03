import struct
import zlib

from revengine.adapters import dwarf
from revengine.core.detect import Kind
from revengine.core.registry import plan_for
from revengine.core.report import Report


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _cu(v):
    body = struct.pack("<HBBI", 5, 1, 8, 0) if v == 5 else struct.pack("<HIB", 4, 0, 8)
    body += bytes(4)
    return struct.pack("<I", len(body)) + body


def _elf_dbg(compress=False):
    info = _cu(5) + _cu(4)
    strs = b"\0GNU C17 12.2.0 -O2 -g\0/home/me/proj/main.c\0util.h\0counter\0"
    flags = 0
    if compress:
        info = struct.pack("<IIQQ", 1, 0, len(info), 1) + zlib.compress(info)
        flags = 0x800
    shstr = b"\0.debug_info\0.debug_str\0.shstrtab\0"

    def shdr(name, typ, fl, off, size):
        return struct.pack("<IIQQQQIIQQ", shstr.index(name), typ, fl, 0, off, size, 0, 0, 1, 0)

    o1 = 64
    o2 = o1 + len(info)
    o3 = o2 + len(strs)
    shoff = o3 + len(shstr)
    shdrs = bytes(64) + shdr(b".debug_info", 1, flags, o1, len(info)) + shdr(b".debug_str", 1, 0, o2, len(strs)) + shdr(b".shstrtab", 3, 0, o3, len(shstr))
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 4, 3)
    assert len(hdr) == 64
    return hdr + info + strs + shstr + shdrs


def _check(f):
    r = _rep()
    dwarf.run(f, r)
    t = _text(r)
    assert r.sections[0].headline == "Info debug DWARF: 2 unit kompilasi, 2 berkas sumber"
    assert "DWARF 5 x1" in t and "DWARF 4 x1" in t and "GNU C17 12.2.0" in t and "/home/me/proj/main.c" in t and "util.h" in t


def test_dwarf_plain(tmp_path):
    f = tmp_path / "a.out"
    f.write_bytes(_elf_dbg())
    _check(f)


def test_dwarf_compressed(tmp_path):
    f = tmp_path / "a.out"
    f.write_bytes(_elf_dbg(compress=True))
    _check(f)


def test_dwarf_absent_is_silent(tmp_path):
    f = tmp_path / "plain"
    f.write_bytes(_elf_dbg().replace(b".debug_info", b".debug_xnfo"))
    r = _rep()
    dwarf.run(f, r)
    assert r.sections == []


def test_registry_plan():
    assert dwarf in plan_for(Kind.ELF)