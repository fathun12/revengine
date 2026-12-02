"""Walk a project folder, skipping VCS, dependency and build folders."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target",
    ".idea", ".vscode", ".next", "bin", "obj", "vendor", ".gradle",
}
MAX_FILES = 20000


def iter_files(root: Path) -> Iterator[Path]:
    count = 0
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            yield Path(base) / name
            count += 1
            if count >= MAX_FILES:
                return