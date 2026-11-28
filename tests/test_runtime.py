from revengine.adapters import runtime
from revengine.core.detect import Kind, detect
from revengine.core.report import Report

LOG = [
    "# revengine runtime log 2026-11-29 01.12.10",
    "01.12.10 | OK | hook AddMoney (1 versi)",
    "01.12.10 | ERROR | hook ModifyCurrency: Ambiguous match found.",
    "01:13:07 | TANDA 1 | total=80000",
    "01:13:14 | UANG | +40 | jenis=Recycle | total=80040",
    "01:13:24 | UANG | 0 | jenis=Build | total=80040",
    "01:13:25 | UANG | +1200 | jenis=Sales | 35 transaksi",
    "01:13:26 | UANG | -500 | jenis=Build | total=80740",
    "01:13:27 | HP | karakter | id=7 | 100 -> 80 (-20) | max=100",
    "01:13:28 | TANDA 2 | total=80740",
    "01:13:29 | UANG | abc",
    "baris rusak tanpa jam",
]


def test_parse_counts_and_both_clock_separators():
    log = runtime.parse(LOG)
    names = [type(i).__name__ for i in log.items]
    assert names.count("Money") == 4 and names.count("Mark") == 2 and names.count("Hp") == 1
    assert len(log.hooks) == 2
    assert log.header == "2026-11-29 01.12.10"
    assert len(log.other) == 1


def test_no_jump_when_totals_match():
    assert runtime._jumps(runtime.parse(LOG)) == []


def test_jump_detected_when_total_changes_outside_addmoney():
    lines = [x.replace("TANDA 2 | total=80740", "TANDA 2 | total=81000") for x in LOG]
    assert runtime._jumps(runtime.parse(lines)) == [(1 * 3600 + 13 * 60 + 28, 260)]


def test_interval_compares_two_marks():
    line = runtime._marks_section(runtime.parse(LOG)).summary[0]
    assert "TANDA 1 -> 2" in line
    assert "uang 80,000 -> 80,740 (+740)" in line
    assert "Sales +1,200 (35x)" in line
    assert "Build -500 (2x)" in line
    assert "HP karakter: 1 perubahan, bersih -20" in line


def test_money_summary_by_kind():
    section = runtime._money_section(runtime.parse(LOG))
    assert section.summary[0] == "Masuk +1,240, keluar -500, bersih +740"
    assert any(line.startswith("Build: masuk +0, keluar -500, 2 transaksi, 1 bernilai 0") for line in section.summary)


def test_run_detects_and_builds_all_sections(tmp_path):
    path = tmp_path / "runtime.log"
    path.write_text("\n".join(LOG), encoding="utf-8")
    assert detect(path) == Kind.RUNTIME_LOG
    report = Report("runtime.log", Kind.RUNTIME_LOG, 0, "")
    runtime.run(path, report)
    assert [s.name for s in report.sections] == ["Sesi", "Uang", "Tanda", "HP"]


def test_scores_summed_per_name_old_and_new_format():
    log = runtime.parse(
        [
            "01:00:00 | MATA UANG | SportsScore, 1, other",
            "01:00:05 | MATA UANG | SportsScore | +12 | 12 kejadian",
            "01:00:05 | MATA UANG | ArtsScore | +3 | 3 kejadian",
        ]
    )
    assert runtime._scores(log) == {"SportsScore": [13, 13], "ArtsScore": [3, 3]}


def test_watch_lines_summed_and_compared_between_marks():
    log = runtime.parse(
        [
            "01:00:00 | TANDA 1 | total=100",
            "01:00:05 | PANTAU | Game.Wallet::Gold | 3 kejadian | selisih +30 | terakhir=70 -> 100",
            "01:00:10 | PANTAU | Game.Wallet::Gold | 2 kejadian | selisih -10 | terakhir=100 -> 90",
            "01:00:11 | TANDA 2 | total=120",
        ]
    )
    assert "Game.Wallet::Gold: 5 kejadian, selisih +20" in runtime._watch_section(log).summary[0]
    assert "Game.Wallet::Gold: 5 kejadian, selisih +20" in runtime._marks_section(log).summary[0]