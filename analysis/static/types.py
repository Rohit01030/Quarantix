"""Shared data types for static analysis engines."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class StaticFindingDraft:
    """Normalized finding emitted by a static engine before ST-XXXX ID assignment."""

    source_tool: str
    severity: str  # info | low | medium | high | critical
    category: str
    title: str
    evidence: dict[str, Any] = field(default_factory=dict)
    untrusted_text: str = ""


@dataclass(frozen=True)
class StaticEngineResult:
    """Outcome of running a single static analysis tool."""

    tool: str
    status: str  # success | failed | skipped
    reason: str
    version: str
    findings: list[StaticFindingDraft] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
