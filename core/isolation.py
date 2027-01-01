"""Fail-closed isolation verifier wrapper for dynamic analysis."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.orm import Session

from core.audit import append_audit
from core.config import Settings

DEFAULT_VERIFIER_PATH = Path(__file__).resolve().parent.parent / "isolation" / "verify_isolation.sh"


class IsolationError(RuntimeError):
    """Raised when sandbox isolation cannot be verified."""


@dataclass(frozen=True)
class IsolationReport:
    """Result of running the pre-flight isolation verifier."""

    ok: bool
    netns: str
    checked_at_utc: str
    details: list[str]
    reason: str


def verify_isolation(
    settings: Settings,
    *,
    verifier_path: Path | None = None,
    use_sudo: bool = True,
    timeout_seconds: int = 30,
) -> IsolationReport:
    """Run the isolation verifier script (fail closed on any error)."""
    script = verifier_path or DEFAULT_VERIFIER_PATH
    checked_at = datetime.now(UTC).isoformat()

    if not script.is_file():
        return IsolationReport(
            ok=False,
            netns=settings.sandbox_netns,
            checked_at_utc=checked_at,
            details=[],
            reason=f"Isolation verifier script missing: {script}",
        )

    cmd = ["sudo", "-n", str(script)] if use_sudo else [str(script)]
    env_overrides = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "SANDBOX_NETNS": settings.sandbox_netns,
        "APP_PORT": str(settings.app_port),
    }

    try:
        proc = subprocess.run(  # noqa: S603
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=env_overrides,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return IsolationReport(
            ok=False,
            netns=settings.sandbox_netns,
            checked_at_utc=checked_at,
            details=[],
            reason=f"Isolation verification failed to execute: {exc}",
        )

    lines = [
        line.strip()
        for line in (proc.stdout + "\n" + proc.stderr).splitlines()
        if line.strip()
    ]
    if proc.returncode != 0:
        reason = lines[-1] if lines else f"Verifier exited with code {proc.returncode}"
        return IsolationReport(
            ok=False,
            netns=settings.sandbox_netns,
            checked_at_utc=checked_at,
            details=lines,
            reason=reason,
        )

    return IsolationReport(
        ok=True,
        netns=settings.sandbox_netns,
        checked_at_utc=checked_at,
        details=lines,
        reason="Isolation verified",
    )


def require_isolation(
    session: Session,
    *,
    case_id: str | None,
    actor: str,
    settings: Settings,
    verifier_path: Path | None = None,
    use_sudo: bool = True,
) -> IsolationReport:
    """Verify isolation, append audit record, and raise IsolationError if unsafe."""
    report = verify_isolation(
        settings,
        verifier_path=verifier_path,
        use_sudo=use_sudo,
    )
    append_audit(
        session,
        actor=actor,
        action="isolation_verified" if report.ok else "isolation_failed",
        case_id=case_id,
        payload={
            "netns": report.netns,
            "ok": report.ok,
            "reason": report.reason,
        },
    )
    session.flush()

    if not report.ok:
        raise IsolationError(report.reason)
    return report
