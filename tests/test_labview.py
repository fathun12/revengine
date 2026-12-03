import struct

from revengine.adapters import labview
from revengine.core.detect import Kind, _blob
from revengine.core.report import Report


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _vi(blocks):
    head = b"RSRC\r\n" + struct.pack(">H", 3) + b"LVIN" + b"LBVW" + struct.pack(">4I", 32, 64, 96, 10)
    return head + blocks.ljust(64, b"\0") + bytes(10)


def test_labview_vi(tmp_path):
    f = tmp_path / "a.vi"
    f.write_bytes(_vi(b"LVSRBDHbFPHbCONP"))
    assert _blob(f.read_bytes()[:4096], f) is Kind.LABVIEW
    r = _rep()
    labview.run(f, r)
    t = _text(r)
    assert "VI (.vi)" in t and "4 blok dikenali" in t and "BDHb (diagram blok)" in t and "sesuai" in t
    assert "diagram mungkin sudah dibuang" not in t


def test_labview_no_diagram(tmp_path):
    f = tmp_path / "b.vi"
    f.write_bytes(_vi(b"LVSRFPHbBDPW"))
    r = _rep()
    labview.run(f, r)
    t = _text(r)
    assert "diagram mungkin sudah dibuang" in t and "hash password diagram" in t


def test_labview_bad_offsets(tmp_path):
    head = b"RSRC\r\n" + struct.pack(">H", 3) + b"LVIN" + b"LBVW" + struct.pack(">4I", 9999, 64, 200, 10)
    f = tmp_path / "c.vi"
    f.write_bytes(head + bytes(80))
    r = _rep()
    labview.run(f, r)
    assert "tidak masuk akal" in _text(r) and "MELEBIHI" in _text(r)


def test_labview_runtime_in_exe(tmp_path):
    f = tmp_path / "app.exe"
    f.write_bytes(b"MZ" + bytes(100) + b"lvrt.dll" + bytes(50))
    r = _rep()
    labview.run(f, r)
    assert "lvrt.dll" in _text(r)
    g = tmp_path / "plain.exe"
    g.write_bytes(b"MZ" + bytes(200))
    r = _rep()
    labview.run(g, r)
    assert r.sections == []