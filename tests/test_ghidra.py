from revengine.adapters import ghidra


def build_output(tmp_path):
    out = tmp_path / "ghidra"
    out.mkdir()
    (out / "functions.tsv").write_text(
        "address\tname\tsize\tcallers\tapis\n"
        "00401000\tFUN_00401000\t120\t3\tReadProcessMemory,WriteProcessMemory\n"
        "00401200\tmain\t60\t1\t\n"
        "00401300\tFUN_00401300\t40\t2\tsend\n",
        encoding="utf-8",
    )
    (out / "pseudocode.c").write_text(
        "// FUN_00401000 @ 00401000\nvoid FUN_00401000(void) {}\n", encoding="utf-8"
    )
    (out / "summary.txt").write_text(
        "language=x86:LE:64:default\nimage_base=00400000\nfunctions=3\nnamed=1\ninteresting=2\ndecompiled=2\n",
        encoding="utf-8",
    )
    return out


def test_summarize(tmp_path):
    sections = {s.name: s for s in ghidra.summarize(build_output(tmp_path))}
    assert list(sections) == ["Ghidra", "Fungsi menarik", "Daftar fungsi"]
    assert sections["Ghidra"].headline == "Ghidra: 3 fungsi, 2 memanggil API mencurigakan"
    top = sections["Fungsi menarik"].summary
    assert top[0].startswith("00401000 FUN_00401000")  # most suspicious calls first
    assert "ReadProcessMemory" in top[0]
    assert len(sections["Daftar fungsi"].detail) == 4