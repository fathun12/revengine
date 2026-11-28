"""Paths shared across the project."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
WORKSPACE = PROJECT_ROOT / "workspace"
TOOLS = PROJECT_ROOT / "tools"