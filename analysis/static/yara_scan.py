"""YARA scanner for APK and decoded artifacts with versioned ruleset hashing."""

from __future__ import annotations

import hashlib
from pathlib import Path

import yara

from analysis.static.types import StaticEngineResult, StaticFindingDraft

DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent.parent / "rules"


def load_yara_ruleset(rules_dir: Path = DEFAULT_RULES_DIR) -> tuple[yara.Rules, str, list[str]]:
    """Compile all .yar files in rules_dir and return (compiled_rules, sha256, file_names)."""
    rule_files = sorted(rules_dir.glob("*.yar"))
    if not rule_files:
        raise FileNotFoundError(f"No .yar rule files found in {rules_dir}")

    digest = hashlib.sha256()
    sources: dict[str, str] = {}
    for rf in rule_files:
        content = rf.read_text(encoding="utf-8")
        digest.update(rf.name.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(content.encode("utf-8"))
        sources[rf.name] = content

    compiled = yara.compile(sources=sources)
    return compiled, digest.hexdigest(), [rf.name for rf in rule_files]


def run_yara_scan(
    sample_path: Path,
    *,
    rules_dir: Path = DEFAULT_RULES_DIR,
    decoded_dir: Path | None = None,
) -> StaticEngineResult:
    """Scan APK (and optional decoded artifacts) with Quarantix YARA rules."""
    yara_ver = getattr(yara, "__version__", "unknown")
    try:
        rules, ruleset_sha256, rule_names = load_yara_ruleset(rules_dir)
    except Exception as exc:  # noqa: BLE001
        return StaticEngineResult(
            tool="yara",
            status="failed",
            reason=f"Failed to compile YARA rules: {exc}",
            version=f"yara-{yara_ver}",
        )

    targets: list[Path] = [sample_path]
    if decoded_dir is not None and decoded_dir.is_dir():
        for ext in ("*.dex", "*.so", "*.xml"):
            targets.extend(sorted(decoded_dir.rglob(ext))[:50])

    seen_matches: dict[str, dict[str, object]] = {}
    for target in targets:
        if not target.is_file() or target.is_symlink():
            continue
        try:
            matches = rules.match(filepath=str(target), timeout=30)
        except yara.Error:
            continue
        for m in matches:
            if m.rule not in seen_matches:
                seen_matches[m.rule] = {
                    "rule": m.rule,
                    "namespace": m.namespace,
                    "meta": dict(m.meta),
                    "matched_file": target.name,
                }

    findings: list[StaticFindingDraft] = []
    for rule_name, info in sorted(seen_matches.items()):
        meta = info["meta"]
        assert isinstance(meta, dict)
        sev = str(meta.get("severity") or "medium").lower()
        cat = str(meta.get("category") or "yara")
        desc = str(meta.get("description") or rule_name)
        findings.append(
            StaticFindingDraft(
                source_tool="yara",
                severity=sev,
                category=f"yara:{cat}",
                title=f"YARA match: {rule_name}",
                evidence={
                    "rule": rule_name,
                    "matched_file": info["matched_file"],
                    "ruleset_sha256": ruleset_sha256,
                },
                untrusted_text=desc,
            )
        )

    return StaticEngineResult(
        tool="yara",
        status="success",
        reason=f"Scanned {len(targets)} target(s) with {len(rule_names)} YARA file(s)",
        version=f"yara-{yara_ver}",
        findings=findings,
        summary={
            "ruleset_sha256": ruleset_sha256,
            "rule_files": rule_names,
            "match_count": len(findings),
        },
    )
