import struct

from revengine.core import gmdata
from revengine.core.engines import describe, detect_game, find_log


def _form(*chunks):
    body = b"".join(cid + struct.pack("<I", len(data)) + data for cid, data in chunks)
    return b"FORM" + struct.pack("<I", len(body)) + body


def _touch(folder, *names):
    for name in names:
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")


def test_gmdata_chunks_and_scripts(tmp_path):
    strg = b"\x00junk gml_Script_budget_money_change\x00 gml_Script_player_hp_get\x00 other\x00"
    win = tmp_path / "data.win"
    win.write_bytes(_form((b"GEN8", b"12345678"), (b"STRG", strg)))
    assert gmdata.chunk_ids(win) == ["GEN8", "STRG"]
    assert gmdata.script_names(win) == ["gml_Script_budget_money_change", "gml_Script_player_hp_get"]


def test_pick_filters_by_keyword():
    names = ["gml_Script_a_money_get", "gml_Script_b_hp", "gml_Script_c_gold_add"]
    assert gmdata.pick(names, ["money", "gold"]) == [names[0], names[2]]
    assert gmdata.pick(names, []) == []
    assert gmdata.pick(["gml_Script_ComponentAgingOld", "gml_Script_GiveGold"], ["gold"]) == ["gml_Script_GiveGold"]


def test_detect_gamemaker_yyc_and_vm(tmp_path):
    yyc = tmp_path / "yyc"
    yyc.mkdir()
    (yyc / "data.win").write_bytes(_form((b"STRG", b"abc")))
    _touch(yyc, "Game.exe", "aurie.log")
    info = detect_game(yyc)
    assert (info.engine, info.backend) == ("GameMaker", "YYC")
    assert "Aurie" in info.frameworks

    vm = tmp_path / "vm"
    vm.mkdir()
    (vm / "data.win").write_bytes(_form((b"CODE", b"x"), (b"STRG", b"y")))
    assert detect_game(vm).backend == "VM"


def test_detect_unity(tmp_path):
    mono = tmp_path / "mono"
    mono.mkdir()
    _touch(mono, "UnityPlayer.dll", "G.exe", "G_Data/Managed/Assembly-CSharp.dll", "BepInEx/core/BepInEx.dll")
    info = detect_game(mono)
    assert info.engine == "Unity Mono" and "BepInEx" in info.frameworks

    il2cpp = tmp_path / "il2cpp"
    il2cpp.mkdir()
    _touch(il2cpp, "UnityPlayer.dll", "GameAssembly.dll", "G_Data/il2cpp_data/Metadata/global-metadata.dat")
    assert detect_game(il2cpp).engine == "Unity IL2CPP"


def test_detect_unreal_and_unknown(tmp_path):
    ue = tmp_path / "ue"
    ue.mkdir()
    _touch(ue, "SB.exe", "SB/Binaries/Win64/SB-Win64-Shipping.exe", "SB/Content/Paks/a.pak")
    assert detect_game(ue).engine == "Unreal Engine"

    empty = tmp_path / "empty"
    empty.mkdir()
    info = detect_game(empty)
    assert info.engine == "tidak dikenal"
    assert any(line.startswith("Mesin") for line in describe(info))


def test_find_log(tmp_path):
    assert find_log(tmp_path) is None
    _touch(tmp_path, "BepInEx/revengine/runtime.log")
    assert find_log(tmp_path).name == "runtime.log"