import pytest

from revengine.core import readcode

C_SAMPLE = '''#include "runtime.h"
#include <stdio.h>
#define MAX_THREADS 4

typedef struct Thread {
  int id;
} Thread;

int proto_only(int a);

/* Runs one guest thread. */
static int run_thread(Thread *t,
                      int flags)
{
  if (t) { return 1; }
  return 0;
}

// Renders audio.
int ngs2_render(void *sys) {
  return 0;
}

static const Entry table[] = {{"sceNgs2SystemRender", ngs2_render}};
'''

PY_SAMPLE = '''"""Prepare a dump."""
import os
from .util import helper

LIMIT = 3


def load(path: str, deep: bool = False) -> dict:
    """Load one file."""
    return {}


class Linker:
    """Links modules."""

    def run(self):
        pass
'''


def test_c_file(tmp_path):
    p = tmp_path / "a.c"
    p.write_text(C_SAMPLE, encoding="utf-8")
    out = readcode.summarize(p)
    text = "\n".join(out)
    assert out[1] == "Include lokal: runtime.h"
    assert "struct Thread" in text
    assert "fn static int run_thread(Thread *t, int flags)" in text
    assert "doc: Runs one guest thread." in text
    assert "doc: Renders audio." in text
    assert "proto_only" not in text.replace("1 prototipe", "")
    assert "1 prototipe" in out[0]
    assert "sceNgs2SystemRender" in text
    assert "MAX_THREADS" in text


def test_python_file(tmp_path):
    p = tmp_path / "a.py"
    p.write_text(PY_SAMPLE, encoding="utf-8")
    text = "\n".join(readcode.summarize(p))
    assert "Impor: os, .util" in text
    assert "doc modul: Prepare a dump." in text
    assert "def load(path: str, deep: bool=False) -> dict" in text
    assert "doc: Load one file." in text
    assert "class Linker  metode: run" in text
    assert "const LIMIT" in text


def test_python_syntax_error(tmp_path):
    p = tmp_path / "b.py"
    p.write_text("def (", encoding="utf-8")
    with pytest.raises(ValueError):
        readcode.summarize(p)


def test_other_files_rejected(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        readcode.summarize(p)