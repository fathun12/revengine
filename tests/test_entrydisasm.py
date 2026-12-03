import struct

from revengine.adapters import entrydisasm
from revengine.core.detect import Kind
from revengine.core.registry import plan_for
from revengine.core.report import Report

CODE = b"\x55\x48\x89\xe5\xc3"


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _elf():
    total = 120 + len(CODE)
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)
    assert len(hdr) == 64 and len(phdr) == 56
    return hdr + phdr + CODE


def _pe():
    dos = b"MZ" + bytes(58) + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 0, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(128)
    sec = struct.pack("<8sIIIIIIHHI", b".text", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    assert len(dos) == 64 and len(coff) == 20 and len(opt) == 240 and len(sec) == 40
    head = dos + b"PE\0\0" + coff + opt + sec
    return head.ljust(0x200, b"\0") + CODE.ljust(0x200, b"\0")


def test_elf_entry(tmp_path):
    f = tmp_path / "a.out"
    f.write_bytes(_elf())
    r = _rep()
    entrydisasm.run(f, r)
    t = _text(r).lower()
    assert r.sections[0].headline == "Instruksi awal dibongkar di 1 titik (x64)"
    assert "entry point @ 0x400078" in t and "push" in t and "ret" in t


def test_pe_entry(tmp_path):
    f = tmp_path / "a.exe"
    f.write_bytes(_pe())
    r = _rep()
    entrydisasm.run(f, r)
    t = _text(r).lower()
    assert r.sections[0].headline == "Instruksi awal dibongkar di 1 titik (x64)"
    assert "entry point @ 0x140001000" in t and "push" in t


def test_not_code_is_silent(tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(b"MZ" + bytes(100))
    r = _rep()
    entrydisasm.run(f, r)
    assert r.sections == []


def test_registry_plan():
    assert entrydisasm in plan_for(Kind.PE_EXE) and entrydisasm in plan_for(Kind.PE_DLL) and entrydisasm in plan_for(Kind.ELF)