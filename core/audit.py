"""Append-only, hash-chained UTC audit log and integrity verifier."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.models import AuditEntry

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditVerificationResult:
    """Outcome of verifying the full audit hash chain."""

    ok: bool
    total_entries: int
    tip_hash: str
    broken_seq: int | None = None
    reason: str = "verified"


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for cryptographic hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def compute_entry_hash(
    *,
    timestamp_utc: str,
    actor: str,
    action: str,
    case_id: str | None,
    payload_json: str,
    prev_hash: str,
) -> str:
    """Compute SHA-256 over an audit record and its predecessor hash."""
    preimage = canonical_json(
        {
            "timestamp_utc": timestamp_utc,
            "actor": actor,
            "action": action,
            "case_id": case_id,
            "payload_json": payload_json,
            "prev_hash": prev_hash,
        }
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def append_audit(
    session: Session,
    *,
    actor: str,
    action: str,
    case_id: str | None = None,
    payload: dict[str, Any] | None = None,
) -> AuditEntry:
    """Append a new hash-chained record to the audit log."""
    last = session.execute(
        select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)
    ).scalar_one_or_none()
    prev_hash = last.entry_hash if last is not None else GENESIS_HASH

    timestamp_utc = datetime.now(UTC).isoformat()
    payload_json = canonical_json(payload if payload is not None else {})
    entry_hash = compute_entry_hash(
        timestamp_utc=timestamp_utc,
        actor=actor,
        action=action,
        case_id=case_id,
        payload_json=payload_json,
        prev_hash=prev_hash,
    )

    entry = AuditEntry(
        timestamp_utc=timestamp_utc,
        actor=actor,
        action=action,
        case_id=case_id,
        payload_json=payload_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    session.add(entry)
    session.flush()
    return entry


def verify_chain(session: Session) -> AuditVerificationResult:
    """Verify every link and hash in the audit log from genesis to tip."""
    entries = list(session.execute(select(AuditEntry).order_by(AuditEntry.seq.asc())).scalars())
    if not entries:
        return AuditVerificationResult(
            ok=True,
            total_entries=0,
            tip_hash=GENESIS_HASH,
            reason="empty chain",
        )

    expected_prev = GENESIS_HASH
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return AuditVerificationResult(
                ok=False,
                total_entries=len(entries),
                tip_hash=expected_prev,
                broken_seq=entry.seq,
                reason=f"prev_hash mismatch at seq={entry.seq}",
            )
        recomputed = compute_entry_hash(
            timestamp_utc=entry.timestamp_utc,
            actor=entry.actor,
            action=entry.action,
            case_id=entry.case_id,
            payload_json=entry.payload_json,
            prev_hash=entry.prev_hash,
        )
        if entry.entry_hash != recomputed:
            return AuditVerificationResult(
                ok=False,
                total_entries=len(entries),
                tip_hash=expected_prev,
                broken_seq=entry.seq,
                reason=f"entry_hash mismatch at seq={entry.seq}",
            )
        expected_prev = entry.entry_hash

    return AuditVerificationResult(
        ok=True,
        total_entries=len(entries),
        tip_hash=expected_prev,
        reason="verified",
    )
