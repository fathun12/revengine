import sys

import pytest

from revengine.core import pipeline
from revengine.core.detect import Kind


def test_strings_finds_url_and_path(tmp_path):
    f = tmp_path / "blob.dat"
    f.write_bytes(b"\x00\x01junk\x00 see http://example.com/api and C:\\Games\\save.dat \x00\x02")
    report = pipeline.analyze(f)
    assert report.kind is Kind.UNKNOWN
    strings = next(s for s in report.sections if s.name == "Strings")
    text = "\n".join(strings.summary)
    assert "URL (1)" in text
    assert "PATH (1)" in text


@pytest.mark.skipif(sys.platform != "win32", reason="needs a Windows executable")
def test_pe_sections_present():
    report = pipeline.analyze(sys.executable)
    names = [s.name for s in report.sections]
    assert report.kind in (Kind.PE_EXE, Kind.PE_DLL)
    assert "Header" in names
    assert "Import" in names


def test_save_writes_files(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "WORKSPACE", tmp_path)
    f = tmp_path / "x.dat"
    f.write_bytes(b"hello world http://a.io")
    folder = pipeline.save(pipeline.analyze(f))
    assert (folder / "report.md").is_file()
    assert (folder / "report.json").is_file()
    assert "Tujuanku" in (folder / "prompt.txt").read_text(encoding="utf-8")