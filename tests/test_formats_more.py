import sqlite3
import struct
import zlib

from revengine.adapters import hardening, pyinstaller
from revengine.core import pipeline
from revengine.core.detect import Kind, detect
from revengine.core.report import Report


def _rep(kind):
    return Report("x", kind, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _pe_bytes(flags, sig=0):
    opt = struct.pack("<H", 0x20B) + bytes(68) + struct.pack("<H", flags) + bytes(112 - 72) + bytes(8 * 16)
    dd = bytearray(opt)
    struct.pack_into("<II", dd, 112 + 32, 0x400, sig)
    fh = struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, len(dd), 0x22)
    return b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"PE\0\0" + fh + bytes(dd) + bytes(64)


def test_hardening_pe(tmp_path):
    f = tmp_path / "a.exe"
    f.write_bytes(_pe_bytes(0x40 | 0x20 | 0x4000, 100))
    r = _rep(Kind.PE_EXE)
    hardening.run(f, r)
    t = _text(r)
    assert "ASLR (DYNAMIC_BASE): ya" in t and "DEP (NX_COMPAT): tidak" in t
    assert "Control Flow Guard (GUARD_CF): ya" in t and "Authenticode: ada" in t
    assert r.sections[0].headline == "Tidak aktif: DEP"


def _elf_bytes(stack_flags, relro, etype=3):
    ph = [struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0, 0, 0x1000), struct.pack("<IIQQQQQQ", 0x6474E551, stack_flags, 0, 0, 0, 0, 0, 16)]
    if relro:
        ph.append(struct.pack("<IIQQQQQQ", 0x6474E552, 4, 0, 0, 0, 0, 0, 1))
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", etype, 62, 1, 0, 64, 0, 0, 64, 56, len(ph), 64, 0, 0)
    return hdr + b"".join(ph) + b"__stack_chk_fail\0"


def test_hardening_elf(tmp_path):
    f = tmp_path / "a"
    f.write_bytes(_elf_bytes(6, True))
    r = _rep(Kind.ELF)
    hardening.run(f, r)
    t = _text(r)
    assert "PIE/ET_DYN: ya" in t and "NX (stack tidak bisa dijalankan): ya" in t and "RELRO: sebagian" in t and "Stack canary: ada" in t
    f.write_bytes(_elf_bytes(7, False, 2))
    r = _rep(Kind.ELF)
    hardening.run(f, r)
    assert "ET_EXEC" in _text(r) and r.sections[0].headline.startswith("Lemah: NX, RELRO")


def test_hardening_elf_needed(tmp_path):
    strtab = b"\0libc.so.6\0libm.so.6\0"
    dyn = struct.pack("<qQ", 1, 1) + struct.pack("<qQ", 1, 11) + struct.pack("<qQ", 5, 0x2000) + struct.pack("<qQ", 24, 0) + struct.pack("<qQ", 0, 0)
    base = 64 + 56 * 2
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0x4000, 0x4000, 0x1000) + struct.pack("<IIQQQQQQ", 2, 6, base, base, base, len(dyn), len(dyn), 8)
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    f = tmp_path / "lib.so"
    f.write_bytes((hdr + ph + dyn).ljust(0x2000, b"\0") + strtab)
    r = _rep(Kind.ELF)
    hardening.run(f, r)
    t = _text(r)
    assert "libc.so.6" in t and "libm.so.6" in t


def test_hardening_macho(tmp_path):
    f = tmp_path / "m"
    f.write_bytes(struct.pack("<IIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0x200000) + bytes(80))
    r = _rep(Kind.MACHO)
    hardening.run(f, r)
    assert "PIE (ASLR): ya" in _text(r)


def _pyi_bytes():
    members = [("main", "s", b"script-bytes"), ("lib/../evil.txt", "x", b"data"), ("python310.dll", "b", b"MZ-binary")]
    blob, toc = b"", b""
    for name, typ, raw in members:
        stored = zlib.compress(raw)
        nm = name.encode() + b"\0"
        nm = nm.ljust((len(nm) + 15) // 16 * 16, b"\0")
        toc += struct.pack("!IIIIBc", 18 + len(nm), len(blob), len(stored), len(raw), 1, typ.encode()) + nm
        blob += stored
    toc_off = len(blob)
    blob += toc
    cookie = struct.pack("!8sIIii64s", b"MEI\x0c\x0b\x0a\x0b\x0e", len(blob) + 88, toc_off, len(toc), 310, b"python310.dll")
    return b"MZ" + bytes(5000) + blob + cookie


def test_pyinstaller_list_and_extract(tmp_path):
    f = tmp_path / "app.exe"
    f.write_bytes(_pyi_bytes())
    r = _rep(Kind.PE_EXE)
    pyinstaller.run(f, r)
    t = _text(r)
    assert "Versi Python: 3.10" in t and "3 anggota" in t and "Skrip masuk: main" in t
    out = tmp_path / "out"
    pyinstaller.extract(f, out)
    assert (out / "main.pyc").read_bytes() == b"script-bytes"
    assert (out / "lib" / "evil.txt").read_bytes() == b"data"
    assert (out / "python310.dll").read_bytes() == b"MZ-binary"
    assert not (tmp_path / "evil.txt").exists()


def test_pyinstaller_ignores_plain_exe(tmp_path):
    f = tmp_path / "plain.exe"
    f.write_bytes(b"MZ" + bytes(9000))
    r = _rep(Kind.PE_EXE)
    pyinstaller.run(f, r)
    assert r.sections == []


def test_sqlite_detect_and_report(tmp_path):
    f = tmp_path / "a.db"
    con = sqlite3.connect(f)
    con.execute("create table users(id integer, email text, password_hash text)")
    con.execute("insert into users values(1, 'x@y.z', 'h')")
    con.execute("create index i on users(id)")
    con.commit()
    con.close()
    assert detect(f) is Kind.SQLITE
    report = pipeline.analyze(f)
    t = _text(report)
    assert "1 tabel" in t and "users, 1 baris" in t and "users.email" in t and "users.password_hash" in t
    assert "x@y.z" not in t
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"SQLite format 3\0" + b"junk" * 50)
    assert pipeline.analyze(bad).sections[0].finding == "tidak diketahui"