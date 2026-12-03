from revengine.core import cppmap


def _reg_project(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "audio.c").write_text(
        "\n".join(
            [
                "int ngs2_system_render(int h) {",
                "    return h;",
                "}",
                "int ngs2_voice_control(int h) {",
                "    return ngs2_system_render(h);",
                "}",
                "static const struct { const char *name; void *fn; } table[] = {",
                '    {"sceNgs2SystemRender", ngs2_system_render},',
                '    {"sceNgs2VoiceControl",',
                "        ngs2_voice_control},",
                '    {"sceNgs2RackCreate", NULL},',
                "};",
                'void log_it(void) { printf("sceNgs2SystemRender"); }',
                "",
            ]
        )
    )
    return tmp_path


def test_registration_pairs(tmp_path):
    proj = cppmap.load(_reg_project(tmp_path))
    defs, _ = cppmap.graph(proj)
    regs = {(r.api, r.line): r for r in cppmap.registrations(proj, defs)}
    assert regs[("sceNgs2SystemRender", 8)].handler.name == "ngs2_system_render"
    assert regs[("sceNgs2VoiceControl", 9)].handler.name == "ngs2_voice_control"
    assert regs[("sceNgs2RackCreate", 11)].handler is None
    assert regs[("sceNgs2SystemRender", 13)].handler is None


def test_trace_follows_name_table(tmp_path):
    proj = cppmap.load(_reg_project(tmp_path))
    text = cppmap.trace(proj, "sceNgs2SystemRender")
    assert "0 fungsi cocok lewat nama, 1 lagi lewat tabel" in text
    assert "sceNgs2SystemRender (src/audio.c:8) -> ngs2_system_render" in text
    assert "Dipanggil oleh (1): src/audio.c:ngs2_voice_control" in text


def test_macro_wrapper_does_not_swallow_namespace(tmp_path):
    (tmp_path / "v.h").write_text(
        "\n".join(
            [
                "VK_DEFINE_HANDLE(VmaAllocator)",
                "",
                "namespace Vulkan {",
                "struct Instance {",
                "    int a;",
                "};",
                "int Make(int a) {",
                "    return a;",
                "}",
                "}",
                "",
            ]
        )
    )
    sf = cppmap.load(tmp_path).files["v.h"]
    assert [f.name for f in sf.funcs] == ["Make"]
    assert sf.types == ["Instance"]