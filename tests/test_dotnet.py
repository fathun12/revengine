from revengine.adapters import dotnet


def test_hit_matches_whole_words_only():
    assert dotnet._hit("MaxHP")
    assert dotnet._hit("InfinityMoney")
    assert dotnet._hit("gold_count")
    assert not dotnet._hit("Ship")
    assert not dotnet._hit("Express")


def test_clean_names():
    assert dotnet._clean("<Health>k__BackingField") == "Health"
    assert dotnet._clean("<Start>b__0") == ""


def test_build_counts_and_detail():
    types = {
        "Game.Player": (["HP", "MaxHP", "speed"], ["AddGold", "Update"]),
        "Game.Util": (["buffer"], ["Run"]),
    }
    section = dotnet._build(types)
    assert "2 class, 4 field, 3 method" in section.summary[0]
    assert any("2 field dan 1 method" in line for line in section.summary)
    assert section.detail[0] == "Game.Player"
    assert "  field: HP, MaxHP" in section.detail


def test_targets_from_properties_and_methods():
    from revengine.adapters import dotnet

    types = {
        "A.Wallet": (["<Gold>k__BackingField", "x"], ["set_Gold", "AddMoney", "get_Gold", ".ctor"]),
        "A.Other": (["name"], ["Run"]),
    }
    assert dotnet._targets(types) == ["A.Wallet::AddMoney", "A.Wallet::Gold"]