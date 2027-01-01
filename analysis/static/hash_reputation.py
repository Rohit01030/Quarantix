"""Offline local hash reputation lookup (no external APIs)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from analysis.static.types import StaticEngineResult, StaticFindingDraft


def run_hash_reputation(sha256: str, db_path: Path) -> StaticEngineResult:
    """Look up an APK SHA-256 against an offline local SQLite reputation database."""
    if not db_path.is_file():
        return StaticEngineResult(
            tool="hash_reputation",
            status="skipped",
            reason=f"Offline hash reputation DB not present at {db_path}",
            version="local-sqlite-v1",
            summary={"sha256": sha256, "match": False},
        )

    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            row = conn.execute(
                "SELECT verdict, family, source FROM hash_reputation WHERE sha256 = ?",
                (sha256.lower(),),
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return StaticEngineResult(
            tool="hash_reputation",
            status="failed",
            reason=f"Local hash DB query error: {exc}",
            version="local-sqlite-v1",
        )

    if row is None:
        return StaticEngineResult(
            tool="hash_reputation",
            status="success",
            reason="Hash not found in local reputation DB",
            version="local-sqlite-v1",
            summary={"sha256": sha256, "match": False},
        )

    verdict, family, source = str(row[0]), str(row[1] or ""), str(row[2] or "local")
    severity = "critical" if verdict.lower() in {"malicious", "malware"} else "info"
    return StaticEngineResult(
        tool="hash_reputation",
        status="success",
        reason=f"Local hash DB match ({verdict})",
        version="local-sqlite-v1",
        findings=[
            StaticFindingDraft(
                source_tool="hash_reputation",
                severity=severity,
                category="hash_reputation",
                title=f"Local hash reputation match: {verdict}"
                + (f" ({family})" if family else ""),
                evidence={"sha256": sha256, "verdict": verdict, "family": family, "source": source},
            )
        ],
        summary={"sha256": sha256, "match": True, "verdict": verdict, "family": family},
    )
