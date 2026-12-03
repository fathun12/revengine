"""Summarize one C/C++ or Python file: definitions, doc lines, local includes/imports. Read-only."""

from __future__ import annotations

import ast
import re
from pathlib import Path

C_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"}
SUFFIXES = C_SUFFIXES | {".py"}
MAX_ITEMS = 80
SIG_CHARS = 200
HEAD_LINES = 8
INCLUDE_RX = re.compile(r'^\s*#\s*include\s+"([^"]+)"')
DEFINE_RX = re.compile(r"^\s*#\s*define\s+(\w+)")
TYPE_RX = re.compile(r"^(?:typedef\s+)?(struct|union|enum|class|namespace)\s+(\w+)")
FUNC_RX = re.compile(r"^[A-Za-z_][\w \t*&:<>,~]*?([A-Za-z_~][\w:~]*)\s*\(")
BODY_RX = re.compile(r"^(?:const|noexcept|override|final|\s)*\{")
REG_RX = re.compile(r'"(sce[A-Za-z0-9_]+)"')
SKIP = {"if", "for", "while", "switch", "return", "else", "sizeof", "typedef", "do", "defined", "case", "goto"}


def _doc_before(lines: list[str], i: int) -> str:
    j = i - 1
    if j < 0:
        return ""
    text = lines[j].strip()
    if text.endswith("*/"):
        k = j
        while k >= 0 and "/*" not in lines[k]:
            k -= 1
        chunk = lines[max(k, 0):j + 1]
        words = " ".join(re.sub(r"^\s*(/\*+|\*+/|\*)\s?", "", ln).replace("*/", "").strip() for ln in chunk)
        return " ".join(words.split())[:220]
    if text.startswith("//"):
        got: list[str] = []
        while j >= 0 and lines[j].strip().startswith("//") and len(got) < 3:
            got.insert(0, lines[j].strip().lstrip("/").strip())
            j -= 1
        return " ".join(" ".join(got).split())[:220]
    return ""


def _head(lines: list[str], i: int) -> tuple[str, str, int] | None:
    text = ""
    for k in range(i, min(i + HEAD_LINES, len(lines))):
        text = f"{text} {lines[k].strip()}".strip()
        depth, start = 0, text.find("(")
        for pos in range(start, len(text)):
            depth += (text[pos] == "(") - (text[pos] == ")")
            if depth == 0:
                return text[:pos + 1], text[pos + 1:].strip(), k
    return None


def _c(path: Path, lines: list[str]) -> list[str]:
    includes = list(dict.fromkeys(m.group(1) for ln in lines if (m := INCLUDE_RX.match(ln))))
    defines = list(dict.fromkeys(m.group(1) for ln in lines if (m := DEFINE_RX.match(ln))))
    regs = list(dict.fromkeys(REG_RX.findall("\n".join(lines))))
    items: list[tuple[int, str]] = []
    protos = 0
    i = 0
    while i < len(lines):
        ln = lines[i]
        if not ln or ln[0] in " \t#}/*;)" or ln.startswith("//"):
            i += 1
            continue
        t = TYPE_RX.match(ln)
        if t and ("{" in ln or (i + 1 < len(lines) and lines[i + 1].strip().startswith("{"))):
            items.append((i, f"{t.group(1)} {t.group(2)}"))
            i += 1
            continue
        m = FUNC_RX.match(ln)
        if m and ln.split("(")[0].split()[0] not in SKIP:
            h = _head(lines, i)
            if h:
                sig, tail, end = h
                is_def = bool(BODY_RX.match(tail)) or (not tail and end + 1 < len(lines) and lines[end + 1].strip().startswith("{"))
                if is_def:
                    items.append((i, f"fn {sig[:SIG_CHARS]}"))
                    i = end + 1
                    continue
                if tail.startswith(";"):
                    protos += 1
        i += 1
    out = [f"File: {path.name} ({len(lines)} baris, {len(items)} definisi, {protos} prototipe)", "Include lokal: " + (", ".join(includes) or "-")]
    if defines:
        out.append(f"Makro: {len(defines)} ({', '.join(defines[:25])}{' ...' if len(defines) > 25 else ''})")
    if regs:
        out.append(f"Registrasi nama sce*: {len(regs)} ({', '.join(regs[:30])}{' ...' if len(regs) > 30 else ''})")
    for i, label in items[:MAX_ITEMS]:
        out.append(f"[{i + 1}] {label}")
        doc = _doc_before(lines, i)
        if doc:
            out.append(f"    doc: {doc}")
    if len(items) > MAX_ITEMS:
        out.append(f"... {len(items) - MAX_ITEMS} definisi lagi tidak ditampilkan")
    out.append("Batasan: dibaca dengan regex, bukan parser C; hanya definisi di awal baris; fungsi yang dibungkus makro bisa salah nama; isi fungsi tidak dibaca")
    return out


def _py(path: Path, text: str) -> list[str]:
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        raise ValueError(f"Python syntax error in {path.name}: {exc}") from None
    mods: list[str] = []
    items: list[tuple[int, str, str]] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            mods += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            mods.append("." * node.level + (node.module or ""))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
            items.append((node.lineno, f"def {node.name}({ast.unparse(node.args)}){ret}"[:SIG_CHARS], ast.get_docstring(node) or ""))
        elif isinstance(node, ast.ClassDef):
            meths = [n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            items.append((node.lineno, f"class {node.name}  metode: {', '.join(meths) or '-'}", ast.get_docstring(node) or ""))
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name) and t.id.isupper()]
            if names:
                items.append((node.lineno, f"const {', '.join(names)}", ""))
    mods = list(dict.fromkeys(mods))
    out = [f"File: {path.name} ({len(text.splitlines())} baris, {len(items)} definisi)", "Impor: " + (", ".join(mods[:30]) or "-")]
    top = ast.get_docstring(tree)
    if top:
        out.append("doc modul: " + " ".join(top.split())[:220])
    for line, label, doc in items[:MAX_ITEMS]:
        out.append(f"[{line}] {label}")
        if doc:
            out.append("    doc: " + " ".join(doc.split())[:220])
    if len(items) > MAX_ITEMS:
        out.append(f"... {len(items) - MAX_ITEMS} definisi lagi tidak ditampilkan")
    out.append("Batasan: hanya definisi tingkat atas dan nama metode; isi fungsi tidak dibaca")
    return out


def summarize(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    out = _py(path, text) if path.suffix.lower() == ".py" else _c(path, text.splitlines())
    return out[:-1] + [f"Bukti: isi berkas {path}", out[-1]]