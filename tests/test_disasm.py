import pytest

from revengine.core import disasm


def test_parse_hex():
    assert disasm.parse_hex("0x55 48,89 e5") == bytes([0x55, 0x48, 0x89, 0xE5])
    for bad in ("", "5", "zz", "55 4"):
        with pytest.raises(ValueError):
            disasm.parse_hex(bad)
    with pytest.raises(ValueError):
        disasm.parse_hex("90" * (disasm.MAX_BYTES + 1))


def test_disassemble_x64():
    pytest.importorskip("capstone")
    rows = disasm.disassemble(disasm.parse_hex("55 48 89 e5 c3"), 0x1000)
    assert rows[0].startswith("0x1000") and rows[0].endswith("push rbp")
    assert rows[-1].endswith("ret") and len(rows) == 3
    with pytest.raises(ValueError):
        disasm.disassemble(b"\x90", 0, "mips")


def test_disassemble_reports_unread_tail():
    pytest.importorskip("capstone")
    rows = disasm.disassemble(b"\x55\xff", 0)
    assert rows[0].endswith("push rbp")
    assert any("tidak terbaca" in r for r in rows)