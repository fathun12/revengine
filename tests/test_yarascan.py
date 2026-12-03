import pytest

yara = pytest.importorskip("yara")

from revengine.adapters import yarascan
from revengine.core.detect import Kind
from revengine.core.registry import plan_for
from revengine.core.report import Report

AES = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
SHA = bytes.fromhex("982f8a42914437" "71cffbc0b5a5dbb5e9")


@pytest.fixture(autouse=True)
def _no_user_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(yarascan, "RULES_DIR", tmp_path / "none")


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def test_upx(tmp_path):
    f = tmp_path / "a.exe"
    f.write_bytes(b"MZ" + bytes(100) + b"UPX0" + bytes(20) + b"UPX1" + bytes(50))
    r = _rep()
    yarascan.run(f, r)
    assert r.sections[0].headline == "YARA: 1 aturan cocok (Packer_UPX)"
    assert r.sections[0].finding == "dugaan"


def test_section_name_packer(tmp_path):
    f = tmp_path / "b.exe"
    f.write_bytes(b"MZ" + bytes(60) + b".vmp0\0\0\0" + bytes(40))
    r = _rep()
    yarascan.run(f, r)
    assert "Packer_VMProtect" in r.sections[0].headline


def test_section_name_needs_mz(tmp_path):
    f = tmp_path / "c.bin"
    f.write_bytes(bytes(60) + b".vmp0\0\0\0" + bytes(40))
    r = _rep()
    yarascan.run(f, r)
    assert r.sections == []


def test_crypto_constants(tmp_path):
    f = tmp_path / "d.bin"
    f.write_bytes(bytes(32) + AES + bytes(32) + SHA + bytes(32))
    r = _rep()
    yarascan.run(f, r)
    t = _text(r)
    assert "Konstanta_AES" in t and "Konstanta_SHA256" in t and "a@0x20" in t


def test_private_key(tmp_path):
    f = tmp_path / "e.bin"
    f.write_bytes(b"x" + b"-----BEGIN RSA PRIVATE KEY-----" + bytes(20))
    r = _rep()
    yarascan.run(f, r)
    assert "Kunci_Privat_Tertanam" in _text(r)


def test_clean_file_is_silent(tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(bytes(500))
    r = _rep()
    yarascan.run(f, r)
    assert r.sections == []


def test_user_rule(tmp_path, monkeypatch):
    folder = tmp_path / "rules"
    folder.mkdir()
    (folder / "hello.yar").write_text('rule Hello { strings: $a = "HELLOSTR" condition: $a }', encoding="utf-8")
    monkeypatch.setattr(yarascan, "RULES_DIR", folder)
    f = tmp_path / "g.bin"
    f.write_bytes(b"..HELLOSTR..")
    r = _rep()
    yarascan.run(f, r)
    assert "[pengguna] Hello" in _text(r)


def test_bad_user_rule_reported_and_builtin_still_runs(tmp_path, monkeypatch):
    folder = tmp_path / "rules"
    folder.mkdir()
    (folder / "bad.yar").write_text("rule {", encoding="utf-8")
    monkeypatch.setattr(yarascan, "RULES_DIR", folder)
    f = tmp_path / "h.bin"
    f.write_bytes(b"UPX!" + bytes(20))
    r = _rep()
    yarascan.run(f, r)
    t = _text(r)
    assert "bad.yar" in t and "Packer_UPX" in t


def test_registry_plan():
    for kind in (Kind.PE_EXE, Kind.PE_DLL, Kind.ELF, Kind.MACHO):
        assert yarascan in plan_for(kind)