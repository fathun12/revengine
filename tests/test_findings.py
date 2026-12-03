import pytest

from revengine.core import bundle
from revengine.core.detect import Kind
from revengine.core.report import FINDINGS, Report, Section
from revengine.render import markdown


def make(finding: str) -> Report:
    section = Section("Tes", summary=["x"], source="s", limit="l", finding=finding)
    return Report("a.bin", Kind.UNKNOWN, 1, "0" * 64, [section])


def test_invalid_finding_is_rejected():
    with pytest.raises(ValueError):
        Section("Tes", finding="tebakan")


def test_markdown_shows_finding():
    assert "- Jenis temuan: dugaan" in markdown.render(make("dugaan"))


def test_markdown_hides_empty_finding():
    assert "Jenis temuan" not in markdown.render(make(""))


def test_to_dict_has_finding():
    assert make("turunan").to_dict()["sections"][0]["finding"] == "turunan"


def test_bundle_keeps_finding_and_verifies():
    built = bundle.build(make("pengamatan").to_dict())
    assert built["records"][0]["finding"] == "pengamatan"
    assert bundle.verify(built) == []


def test_bundle_rejects_unknown_finding():
    data = make("pengamatan").to_dict()
    data["sections"][0]["finding"] = "tebakan"
    assert any("tidak dikenal" in p for p in bundle.verify(bundle.build(data)))