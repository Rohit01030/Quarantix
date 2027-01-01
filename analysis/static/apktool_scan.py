"""Safe apktool decoding and untrusted string/URL extraction."""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
from pathlib import Path

from analysis.static.types import StaticEngineResult, StaticFindingDraft
from core.config import Settings

logger = logging.getLogger(__name__)

_URL_RE = re.compile(r"https?://[^\s\"'<>\\]{4,200}")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)


def _apktool_version() -> str:
    try:
        proc = subprocess.run(  # noqa: S603
            ["apktool", "--version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return (proc.stdout or proc.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "missing"


def run_apktool_scan(
    sample_path: Path,
    scratch_dir: Path,
    settings: Settings,
    *,
    timeout_seconds: int = 120,
) -> StaticEngineResult:
    """Decode APK resources/smali into scratch_dir with strict size and file caps."""
    if shutil.which("apktool") is None:
        return StaticEngineResult(
            tool="apktool",
            status="skipped",
            reason="apktool binary not found on PATH",
            version="missing",
        )

    version = _apktool_version()
    out_dir = scratch_dir / "apktool_out"
    if out_dir.exists():
        shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.parent.mkdir(parents=True, exist_ok=True)

    try:
        proc = subprocess.run(  # noqa: S603
            ["apktool", "d", "-f", "-s", "-o", str(out_dir), str(sample_path)],
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        shutil.rmtree(out_dir, ignore_errors=True)
        return StaticEngineResult(
            tool="apktool",
            status="failed",
            reason=f"apktool execution failed: {exc}",
            version=version,
        )

    if proc.returncode != 0:
        err_msg = (proc.stderr or proc.stdout or "").strip()[:300]
        return StaticEngineResult(
            tool="apktool",
            status="failed",
            reason=f"apktool exited with {proc.returncode}: {err_msg}",
            version=version,
        )

    urls: set[str] = set()
    ips: set[str] = set()
    file_count = 0
    total_bytes = 0

    for path in out_dir.rglob("*"):
        if path.is_symlink():
            shutil.rmtree(out_dir, ignore_errors=True)
            return StaticEngineResult(
                tool="apktool",
                status="failed",
                reason=f"Symlink produced during apktool decode: {path.name}",
                version=version,
            )
        if not path.is_file():
            continue
        file_count += 1
        total_bytes += path.stat().st_size
        if (
            file_count > settings.max_apk_entries
            or total_bytes > settings.max_apk_uncompressed_bytes
        ):
            shutil.rmtree(out_dir, ignore_errors=True)
            return StaticEngineResult(
                tool="apktool",
                status="failed",
                reason="Decoded apktool output exceeded safety size/entry limits",
                version=version,
            )
        if path.suffix in {".xml", ".smali", ".txt", ".json", ".properties"} and len(urls) < 100:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for match in _URL_RE.findall(text):
                if len(urls) < 100:
                    urls.add(match[:200])
            for ip in _IPV4_RE.findall(text):
                if len(ips) < 50 and not ip.startswith(("0.", "127.")):
                    ips.add(ip)

    findings: list[StaticFindingDraft] = []
    if urls:
        findings.append(
            StaticFindingDraft(
                source_tool="apktool",
                severity="info",
                category="extracted_urls",
                title=f"Extracted {len(urls)} URL(s) from decoded resources/smali",
                evidence={"count": len(urls), "sample": sorted(urls)[:20]},
                untrusted_text="\n".join(sorted(urls)[:20]),
            )
        )
    if ips:
        findings.append(
            StaticFindingDraft(
                source_tool="apktool",
                severity="low",
                category="extracted_ips",
                title=f"Extracted {len(ips)} IPv4 literal(s) from decoded resources/smali",
                evidence={"count": len(ips), "sample": sorted(ips)[:20]},
                untrusted_text=", ".join(sorted(ips)[:20]),
            )
        )

    return StaticEngineResult(
        tool="apktool",
        status="success",
        reason="apktool decode and indicator extraction completed",
        version=version,
        findings=findings,
        summary={
            "decoded_files": file_count,
            "decoded_bytes": total_bytes,
            "url_count": len(urls),
            "ip_count": len(ips),
            "out_dir": str(out_dir),
        },
    )
