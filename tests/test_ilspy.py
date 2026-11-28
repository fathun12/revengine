from revengine.adapters import ilspy
from revengine.core.report import Section


def test_targets_skip_ui_classes():
    section = Section(
        "DotNet",
        detail=["A.SchoolModule", "  field: x", "A.MileStonePanel", "  field: y", "ColorPlatteUtil", "A.Organization"],
    )
    assert ilspy._targets(section) == ["A.SchoolModule", "A.Organization"]


def test_lines_keep_only_trainer_like_code():
    code = "using Money;\npublic int money => currencyPacket.Gold;\nprivate int speed;\n// gold"
    assert ilspy._lines(code) == ["public int money => currencyPacket.Gold;"]


def test_lines_remove_duplicates():
    assert ilspy._lines("int hp;\nint hp;") == ["int hp;"]


def test_core_classes_come_first():
    section = Section("DotNet", detail=["A.Organization", "  field: score", "A.SchoolModule", "  field: money"])
    assert ilspy._targets(section) == ["A.SchoolModule", "A.Organization"]