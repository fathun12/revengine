from revengine.adapters import ghidra


def test_max_bytes_env(monkeypatch):
    monkeypatch.delenv("REVENGINE_GHIDRA_MAX_MB", raising=False)
    assert ghidra._max_bytes() == ghidra.MAX_BYTES
    monkeypatch.setenv("REVENGINE_GHIDRA_MAX_MB", "200")
    assert ghidra._max_bytes() == 200 * 1024 * 1024
    monkeypatch.setenv("REVENGINE_GHIDRA_MAX_MB", "abc")
    assert ghidra._max_bytes() == ghidra.MAX_BYTES