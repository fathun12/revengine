import struct

from revengine.adapters import entrydisasm
from revengine.core import disasm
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
    assert "entry point @ 0x400078" in t and "push" in t and "ret" in t and "relatif basis muat" not in t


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


def test_disasm_arm_modes():
    assert disasm.disassemble(bytes.fromhex("c0035fd6"), 0, "arm64")[0].endswith("ret")
    assert disasm.disassemble(bytes.fromhex("1eff2fe1"), 0, "arm")[0].endswith("bx lr")
    assert disasm.disassemble(bytes.fromhex("7047"), 0, "thumb")[0].endswith("bx lr")


def _so_arm64():
    code = bytes.fromhex("c0035fd6")
    dynstr = b"\0Java_x\0"
    dynsym = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0x1000 + 120, len(code))
    shstr = b"\0.dynsym\0.dynstr\0.shstrtab\0"
    o_str = 124
    o_sym = o_str + len(dynstr)
    o_shs = o_sym + len(dynsym)
    shoff = o_shs + len(shstr)
    total = shoff + 4 * 64

    def shdr(name, typ, off, size, link):
        return struct.pack("<IIQQQQIIQQ", shstr.index(name), typ, 0, 0, off, size, link, 0, 1, 24 if typ == 11 else 0)

    shdrs = bytes(64) + shdr(b".dynsym", 11, o_sym, len(dynsym), 2) + shdr(b".dynstr", 3, o_str, len(dynstr), 0) + shdr(b".shstrtab", 3, o_shs, len(shstr), 0)
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, shoff, 0, 64, 56, 1, 64, 4, 3)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x1000, 0x1000, total, total, 0x1000)
    assert len(hdr) == 64 and len(phdr) == 56
    return hdr + phdr + code + dynstr + dynsym + shstr + shdrs


def test_so_arm64_exports(tmp_path):
    f = tmp_path / "libx.so"
    f.write_bytes(_so_arm64())
    r = _rep()
    entrydisasm.run(f, r)
    t = _text(r).lower()
    assert r.sections[0].headline == "Instruksi awal dibongkar di 1 titik (arm64)"
    assert "ekspor java_x (relatif basis muat) @ 0x1078" in t and "ret" in t


def test_registry_plan():
    assert entrydisasm in plan_for(Kind.PE_EXE) and entrydisasm in plan_for(Kind.PE_DLL) and entrydisasm in plan_for(Kind.ELF)