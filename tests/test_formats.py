import importlib.util
import marshal
import struct

from revengine.core import pipeline
from revengine.core.detect import Kind


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary)


def _elf64(imports, exports):
    dynstr = bytearray(b"\0")

    def name(text):
        offset = len(dynstr)
        dynstr.extend(text.encode() + b"\0")
        return offset

    syms = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
    for n in imports:
        syms += struct.pack("<IBBHQQ", name(n), 0x12, 0, 0, 0, 0)
    for n in exports:
        syms += struct.pack("<IBBHQQ", name(n), 0x12, 0, 1, 0x1000, 8)
    shstr = b"\0.dynstr\0.dynsym\0.shstrtab\0"
    dynstr_at = 64
    dynsym_at = dynstr_at + len(dynstr)
    shstr_at = dynsym_at + len(syms)
    table_at = shstr_at + len(shstr)

    def section(name_idx, kind, offset, size, link=0):
        return struct.pack(
            "<IIQQQQIIQQ", name_idx, kind, 0, 0, offset, size, link, 0, 1, 24 if kind == 11 else 0
        )

    table = (
        section(0, 0, 0, 0)
        + section(1, 3, dynstr_at, len(dynstr))
        + section(9, 11, dynsym_at, len(syms), link=1)
        + section(17, 3, shstr_at, len(shstr))
    )
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    header += struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, table_at, 0, 64, 0, 0, 64, 4, 3)
    return header + bytes(dynstr) + syms + shstr + table


def test_elf_reads_symbols(tmp_path):
    f = tmp_path / "libgame.so"
    f.write_bytes(_elf64(["ptrace", "malloc"], ["Java_com_game_Native_init", "JNI_OnLoad"]))
    report = pipeline.analyze(f)
    text = _text(report)
    assert report.kind is Kind.ELF
    assert "ARM64" in text
    assert "Anti-debug: ptrace" in text
    assert "Java_com_game_Native_init" in text


def test_pyc_reads_imports_and_functions(tmp_path):
    code = compile("import socket\ndef hack():\n    return 'secret-key-value'\n", "x.py", "exec")
    f = tmp_path / "x.pyc"
    f.write_bytes(importlib.util.MAGIC_NUMBER + bytes(12) + marshal.dumps(code))
    report = pipeline.analyze(f)
    text = _text(report)
    assert report.kind is Kind.PYC
    assert "socket" in text
    assert "hack" in text


def test_pyc_other_version_reads_header_only(tmp_path):
    f = tmp_path / "old.pyc"
    f.write_bytes((3394).to_bytes(2, "little") + b"\r\n" + bytes(12) + b"junk")
    text = _text(pipeline.analyze(f))
    assert "Versi Python: 3.7" in text
    assert "Isi kode tidak dibaca" in text


def test_strings_ignores_weak_path_and_license_lines(tmp_path):
    f = tmp_path / "noise.dat"
    f.write_bytes(b"\x00 O:\\Wo_ \x00 SPDX-License-Identifier: MIT \x00")
    strings = next(s for s in pipeline.analyze(f).sections if s.name == "Strings")
    text = "\n".join(strings.summary)
    assert "PATH" not in text
    assert "KEYWORD" not in text