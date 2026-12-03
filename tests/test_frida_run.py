import sys
import types

import pytest

from revengine.core import frida_run


class FakeScript:
    def __init__(self, feed):
        self.feed, self.handler, self.unloaded = feed, None, False

    def on(self, event, handler):
        self.handler = handler

    def load(self):
        for message in self.feed:
            self.handler(message, None)

    def unload(self):
        self.unloaded = True


class FakeSession:
    def __init__(self, script):
        self.script, self.detached = script, False

    def on(self, event, handler):
        pass

    def create_script(self, source):
        return self.script

    def detach(self):
        self.detached = True


class FakeDevice:
    def __init__(self, session):
        self.session = session

    def enumerate_processes(self):
        return [types.SimpleNamespace(pid=7, name="Game.exe"), types.SimpleNamespace(pid=9, name="Other.exe")]

    def attach(self, pid):
        assert pid == 7
        return self.session


def _fake_frida(monkeypatch, feed):
    script = FakeScript(feed)
    session = FakeSession(script)
    module = types.SimpleNamespace(__version__="0.0-test", get_local_device=lambda: FakeDevice(session))
    monkeypatch.setitem(sys.modules, "frida", module)
    return script, session


def _call(ret):
    return {"type": "send", "payload": {"kind": "call", "args": ["0x1"], "ret": ret}}


def test_script_for():
    assert "Process.enumerateModules" in frida_run.script_for("modules")
    js = frida_run.script_for("trace", "Game.dll", "0x1A2B0")
    assert "const symbol = null;" in js and "base.add(107184)" in js
    assert 'const symbol = "GetHp";' in frida_run.script_for("trace", "Game.dll", "GetHp")
    for bad in (("trace", "", "GetHp"), ("trace", "a.dll", "x y;"), ("other", "", "")):
        with pytest.raises(ValueError):
            frida_run.script_for(*bad)


def test_collector_caps_and_summary():
    box = frida_run.Collector(max_messages=2, max_chars=20)
    for ret in ("0x64", "0x64", "0x50"):
        box.add(_call(ret))
    box.add({"type": "error", "description": "boom"})
    assert (box.total, len(box.rows), box.dropped, box.cut) == (4, 2, 1, 2)
    assert box.errors == ["boom"]
    summary = box.call_summary()
    assert summary[0] == "Panggilan: 3" and "0x64 (100) x2" in summary[1]
    assert any("1 pesan" in note for note in box.limit_notes())


def test_list_processes(monkeypatch):
    _fake_frida(monkeypatch, [])
    assert frida_run.list_processes("game") == ["7  Game.exe"]


def test_capture_builds_report(monkeypatch):
    script, session = _fake_frida(monkeypatch, [_call("0x64"), _call("0x64"), {"type": "send", "payload": {"kind": "hooked"}}])
    report = frida_run.capture("game.exe", "js", "trace x", seconds=0.1)
    assert report.report_id.startswith("frida-Game.exe-")
    assert [s.name for s in report.sections] == ["Sesi Frida", "Pesan Frida"]
    summary = report.sections[0].summary
    assert "Proses: Game.exe (pid 7)" in summary and "Panggilan: 2" in summary
    assert script.unloaded and session.detached
    assert "Terlepas sendiri sebelum waktu habis: tidak" in summary


def test_capture_reports_early_detach(monkeypatch):
    script, session = _fake_frida(monkeypatch, [])
    handlers = {}
    session.on = lambda event, handler: handlers.update({event: handler})
    script.load = lambda: handlers["detached"]("process-terminated")
    report = frida_run.capture("game.exe", "js", "x", seconds=5)
    assert "Terlepas sendiri sebelum waktu habis: process-terminated" in report.sections[0].summary


def test_capture_unknown_process(monkeypatch):
    _fake_frida(monkeypatch, [])
    with pytest.raises(ValueError):
        frida_run.capture("nope.exe", "js", "x", seconds=0.1)


def test_watch_script():
    js = frida_run.watch_script("0x23C520B6600", 8, 5)
    assert 'ptr("0x23C520B6600")' in js and "const size = 8;" in js and "setHardwareWatchpoint" in js
    assert "}, 4300);" in js
    for bad in (("23C520B6600", 8), ("0xZZ", 8), ("0x10", 3)):
        with pytest.raises(ValueError):
            frida_run.watch_script(*bad)


def test_script_from_file(tmp_path):
    ok = tmp_path / "ok.js"
    ok.write_text("send(1);", encoding="utf-8")
    assert frida_run.script_from_file(f'"{ok}"') == "send(1);"
    bad = tmp_path / "bad.js"
    bad.write_text("Memory.protect(a, 1, 'rwx');", encoding="utf-8")
    with pytest.raises(ValueError):
        frida_run.script_from_file(str(bad))
    with pytest.raises(ValueError):
        frida_run.script_from_file(str(tmp_path / "none.js"))
    watch = tmp_path / "watch.js"
    watch.write_text(frida_run.watch_script("0x1000", 4, 5), encoding="utf-8")
    assert "setHardwareWatchpoint" in frida_run.script_from_file(str(watch))


class SpawnDevice(FakeDevice):
    def __init__(self, session):
        super().__init__(session)
        self.calls = []

    def spawn(self, argv):
        self.calls.append(("spawn", argv))
        return 7

    def resume(self, pid):
        self.calls.append(("resume", pid))

    def kill(self, pid):
        self.calls.append(("kill", pid))


def test_capture_spawn(monkeypatch, tmp_path):
    exe = tmp_path / "Game.exe"
    exe.write_bytes(b"MZ")
    script = FakeScript([_call("0x1")])
    session = FakeSession(script)
    device = SpawnDevice(session)
    module = types.SimpleNamespace(__version__="0.0-test", get_local_device=lambda: device)
    monkeypatch.setitem(sys.modules, "frida", module)
    report = frida_run.capture(str(exe), "js", "modules (spawn)", seconds=0.1, spawn=True)
    assert device.calls == [("spawn", [str(exe)]), ("resume", 7), ("kill", 7)]
    assert "Proses: Game.exe (pid 7)" in report.sections[0].summary
    assert script.unloaded and session.detached


def test_capture_spawn_missing_file(monkeypatch, tmp_path):
    _fake_frida(monkeypatch, [])
    with pytest.raises(ValueError):
        frida_run.capture(str(tmp_path / "none.exe"), "js", "x", seconds=0.1, spawn=True)
