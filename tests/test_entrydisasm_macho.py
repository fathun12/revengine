import struct

from revengine.adapters import entrydisasm
from revengine.core.detect import Kind
from revengine.core.registry import plan_for
from revengine.core.report import Report


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _thin():
    seg = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT", 0x100000000, 0x300, 0, 0x300, 5, 5, 0, 0)
    main = struct.pack("<IIQQ", 0x80000028, 24, 0x100, 0)
    sym = struct.pack("<IIIIII", 0x2, 24, 0x200, 1, 0x240, 8)
    cmds = seg + main + sym
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 3, len(cmds), 0, 0)
    body = bytearray(0x300)
    body[: 32 + len(cmds)] = hdr + cmds
    body[0x100:0x105] = bytes.fromhex("554889e5c3")
    body[0x120:0x123] = bytes.fromhex("31c0c3")
    body[0x200:0x210] = struct.pack("<IBBHQ", 1, 0x0F, 1, 0, 0x100000000 + 0x120)
    body[0x240:0x248] = b"\0_Foo\0\0\0"
    return bytes(body)


def test_macho_thin(tmp_path):
    f = tmp_path / "app"
    f.write_bytes(_thin())
    r = _rep()
    entrydisasm.run(f, r)
    t = _text(r)
    assert "entry point @ 0x100000100" in t and "push rbp" in t
    assert "ekspor Foo @ 0x100000120" in t and "xor eax, eax" in t
    assert "x64" in r.sections[0].headline


def test_macho_universal(tmp_path):
    thin = _thin()
    f = tmp_path / "uni"
    f.write_bytes(b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) + struct.pack(">IIIII", 0x01000007, 3, 64, len(thin), 6) + bytes(36) + thin)
    r = _rep()
    entrydisasm.run(f, r)
    t = _text(r)
    assert "entry point [x64] @ 0x100000100" in t and "ekspor Foo [x64] @ 0x100000120" in t


def test_macho_garbage_is_silent(tmp_path):
    f = tmp_path / "bad"
    f.write_bytes(b"\xcf\xfa\xed\xfe" + bytes(40))
    r = _rep()
    entrydisasm.run(f, r)
    assert r.sections == []


def test_registry_macho_plan():
    assert entrydisasm in plan_for(Kind.MACHO)