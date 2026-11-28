import pytest

from revengine.core import query


def test_analyses_lists_only_folders_with_kept_project(tmp_path, monkeypatch):
    monkeypatch.setattr(query, "WORKSPACE", tmp_path)
    (tmp_path / "a.exe-11111111" / "ghidra").mkdir(parents=True)
    (tmp_path / "a.exe-11111111" / "ghidra" / "project.txt").write_text("x")
    (tmp_path / "b.exe-22222222" / "ghidra").mkdir(parents=True)
    assert query.analyses() == ["a.exe-11111111"]


def test_ask_rejects_unknown_command_and_missing_analysis(tmp_path, monkeypatch):
    monkeypatch.setattr(query, "WORKSPACE", tmp_path)
    with pytest.raises(ValueError):
        query.ask("x", "hack")
    (tmp_path / "a-1").mkdir()
    with pytest.raises(ValueError):
        query.ask("a-1", "functions")