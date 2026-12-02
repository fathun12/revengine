from revengine.core.engines import detect_game
from revengine.core.installer import apply, plan_install, targets_path, uninstall


def _touch(folder, *names, data=b"x"):
    for name in names:
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def _unity(tmp_path):
    game = tmp_path / "Game"
    _touch(game, "UnityPlayer.dll", "G_Data/Managed/Assembly-CSharp.dll", "BepInEx/core/BepInEx.dll")
    return game


def _project(tmp_path):
    root = tmp_path / "proj"
    _touch(root, "tools/plugin-build/RevengineLogger.dll", "tools/plugin-build/RevengineGM.dll", data=b"NEW")
    return root


def test_plan_reports_problems(tmp_path):
    ws = tmp_path / "ws"
    plan = plan_install(detect_game(_unity(tmp_path)), root=tmp_path / "none", workspace=ws)
    assert plan.steps == [] and any("belum dibangun" in p for p in plan.problems)
    other = tmp_path / "other"
    other.mkdir()
    assert plan_install(detect_game(other), root=_project(tmp_path), workspace=ws).problems


def test_backup_keeps_first_original_and_restores(tmp_path):
    game = _unity(tmp_path)
    ws = tmp_path / "ws"
    dest = game / "BepInEx/plugins/RevengineLogger.dll"
    _touch(game, "BepInEx/plugins/RevengineLogger.dll", data=b"OLD")
    _touch(game, "BepInEx/plugins/ModGuruJenius.dll", data=b"MINE")
    plan = plan_install(detect_game(game), root=_project(tmp_path), workspace=ws)
    assert not plan.problems and plan.steps[0].replaces
    apply(plan, workspace=ws)
    apply(plan, workspace=ws)  # a second install must not overwrite the first backup
    assert dest.read_bytes() == b"NEW"
    assert (game / "BepInEx/plugins/ModGuruJenius.dll").read_bytes() == b"MINE"
    uninstall(game, workspace=ws)
    assert dest.read_bytes() == b"OLD"
    assert (game / "BepInEx/plugins/ModGuruJenius.dll").read_bytes() == b"MINE"


def test_uninstall_removes_new_file(tmp_path):
    game = _unity(tmp_path)
    ws = tmp_path / "ws"
    apply(plan_install(detect_game(game), root=_project(tmp_path), workspace=ws), workspace=ws)
    dest = game / "BepInEx/plugins/RevengineLogger.dll"
    assert dest.is_file()
    uninstall(game, workspace=ws)
    assert not dest.exists()


def test_gamemaker_plan_needs_targets(tmp_path):
    game = tmp_path / "Norland"
    ws = tmp_path / "ws"
    _touch(game, "data.win", "Norland.exe", "mods/aurie/YYToolkit.dll")
    info = detect_game(game)
    root = _project(tmp_path)
    assert any("Daftar target" in p for p in plan_install(info, root=root, workspace=ws).problems)
    _touch(ws / "targets", targets_path(info, ws).name, data=b"# t\n")
    plan = plan_install(info, root=root, workspace=ws)
    assert not plan.problems
    assert [s.dest.name for s in plan.steps] == ["RevengineGM.dll", "targets.txt"]