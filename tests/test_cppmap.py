from revengine.adapters import cppsource
from revengine.core import cppmap
from revengine.core.detect import Kind
from revengine.core.report import Report


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _project(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text(
        "\n".join(
            [
                '#include "b.h"',
                "#include <vulkan/vulkan.h>",
                "",
                "static int helper(int x) {",
                "    return x + 1;",
                "}",
                "",
                "int sceKernelFoo(int a) {",
                "    if (a > 0) {",
                "        return helper(a);",
                "    }",
                "    return sceKernelBar(a);",
                "}",
                "",
                'static const char *names[] = { "sceKernelFoo", "sceKernelBar" };',
                "",
            ]
        )
    )
    (src / "b.h").write_text(
        "\n".join(
            [
                "#ifndef B_H",
                "#define B_H",
                "#ifdef __cplusplus",
                'extern "C" {',
                "#endif",
                "int sceKernelBar(int a);",
                "#ifdef __cplusplus",
                "}",
                "#endif",
                "#endif",
                "",
            ]
        )
    )
    (src / "b.c").write_text('#include "b.h"\nint sceKernelBar(int a) { return a * 2; }\n')
    lib = tmp_path / "third_party" / "lib"
    lib.mkdir(parents=True)
    (lib / "x.c").write_text("int skipped(void) { return 0; }\n")
    return tmp_path


def test_functions_and_calls(tmp_path):
    proj = cppmap.load(_project(tmp_path))
    a = proj.files["src/a.c"]
    assert {f.name for f in a.funcs} == {"helper", "sceKernelFoo"}
    foo = next(f for f in a.funcs if f.name == "sceKernelFoo")
    assert {"helper", "sceKernelBar"} <= foo.calls
    assert "if" not in foo.calls
    assert foo.line > 0 and foo.lines > 1
    assert [f.name for f in proj.files["src/b.h"].funcs] == []
    assert "sceKernelFoo" in a.apis


def test_third_party_is_skipped(tmp_path):
    proj = cppmap.load(_project(tmp_path))
    assert proj.third == 1
    assert "third_party/lib/x.c" not in proj.files


def test_includes_and_graph(tmp_path):
    proj = cppmap.load(_project(tmp_path))
    links, system, _ = cppmap.include_links(proj)
    assert links["src/a.c"] == ["src/b.h"]
    assert "vulkan/vulkan.h" in system
    defs, callers = cppmap.graph(proj)
    assert callers["sceKernelBar"] == {"src/a.c:sceKernelFoo"}
    assert "sceKernelFoo" not in callers


def test_namespace_class_and_qualified_names(tmp_path):
    (tmp_path / "c.cpp").write_text(
        "\n".join(
            [
                "namespace demo {",
                "struct Box { int w; int h; };",
                "class Vec {",
                "public:",
                "    int get() const { return 1; }",
                "};",
                "int Vec_len(const Vec& v) {",
                "    return v.get();",
                "}",
                "}",
                "int Foo::bar(int a) const noexcept {",
                "    return a;",
                "}",
                "",
            ]
        )
    )
    sf = cppmap.load(tmp_path).files["c.cpp"]
    assert {f.name for f in sf.funcs} == {"Vec_len", "Foo::bar"}
    assert set(sf.types) == {"Box", "Vec"}
    assert "get" in next(f for f in sf.funcs if f.name == "Vec_len").calls


def test_trace(tmp_path):
    proj = cppmap.load(_project(tmp_path))
    text = cppmap.trace(proj, "kernelfoo")
    assert "sceKernelFoo" in text
    assert "Tidak dipanggil dari proyek" in text
    assert "Memanggil (2)" in text
    assert "helper" in text
    assert "Tidak ada yang cocok" in cppmap.trace(proj, "zzzz")


def test_adapter_sections(tmp_path):
    root = _project(tmp_path)
    r = _rep()
    cppsource.run(root, r)
    names = {s.name for s in r.sections}
    assert {"Cpp ringkasan", "Cpp modul", "Cpp fungsi", "Cpp api", "Cpp include"} <= names
    t = _text(r)
    assert "3 berkas C/C++ dibaca" in t
    assert "sceKernel x2" in t
    assert "Fungsi sce* terdefinisi: 2" in t
    assert "src/b.h x2" in t
    assert "vulkan/vulkan.h x1" in t


def test_adapter_ignores_non_cpp_folder(tmp_path):
    (tmp_path / "readme.txt").write_text("hi")
    r = _rep()
    cppsource.run(tmp_path, r)
    assert r.sections == []