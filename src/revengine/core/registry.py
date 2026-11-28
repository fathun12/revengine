"""Plan stage: which analyzers run for which file type. Add a row to add a tool."""

from __future__ import annotations

from types import ModuleType

from revengine.adapters import jadx, pe, strings
from revengine.core.detect import Kind

PLAN: dict[Kind, list[ModuleType]] = {
    Kind.PE_EXE: [pe, strings],
    Kind.PE_DLL: [pe, strings],
    Kind.APK: [jadx],
    Kind.ELF: [strings],
    Kind.DEX: [strings],
    Kind.PYC: [strings],
    Kind.UNKNOWN: [strings],
}


def plan_for(kind: Kind) -> list[ModuleType]:
    return PLAN.get(kind, [])