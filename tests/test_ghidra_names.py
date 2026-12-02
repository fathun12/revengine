from types import SimpleNamespace

from revengine.adapters import ghidra
from revengine.core.report import Section


def _write(tmp_path, rows):
    header = "address\tname\tcallees\tstrings\n"
    (tmp_path / "callmap.tsv").write_text(header + "\n".join(rows) + "\n", encoding="utf-8")


def test_names_from_log_and_source_file(tmp_path):
    _write(tmp_path, [
        "180017f90\tFUN_180017f90\t\t[%s:%d] GmpGetRunnerInterface() => %s;;YYToolkit\\source\\Interface.cpp",
    ])
    sections = ghidra._names(tmp_path)
    text = "\n".join(sections[0].summary)
    assert "GmpGetRunnerInterface" in text
    assert "Interface.cpp" in text


def test_names_empty_without_hints(tmp_path):
    _write(tmp_path, ["1\tFUN_1\t\t"])
    assert ghidra._names(tmp_path) == []


def test_exports_parsed_from_export_section():
    report = SimpleNamespace(sections=[Section("Export", summary=["2 fungsi diekspor: DllMain, Foo (+3 lagi)"])])
    assert ghidra._exports(report) == ["DllMain", "Foo"]


def test_callmap_starts_at_exports_and_hides_compiler_noise(tmp_path):
    _write(tmp_path, [
        "1\tentry\t__scrt_foo@2|DllMain@3\t",
        "2\t__scrt_foo\t\t",
        "3\tDllMain\tHelper@4\t",
        "4\tHelper\t\t",
    ])
    (tmp_path / "summary.txt").write_text("entry=1\n", encoding="utf-8")
    tree = ghidra._callmap(tmp_path, ["DllMain"])[0].summary
    assert tree[0].startswith("DllMain")
    assert any("Helper" in line for line in tree)
    assert not any("__scrt_" in line for line in tree)