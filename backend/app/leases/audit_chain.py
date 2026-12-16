"""Tamper-evident SHA-256 hash-chained audit ledger for JIT lease non-repudiation.

Every lifecycle mutation (`requested`, `approved`, `denied`, `break_glass_activated`,
`extended`, `revoked_early`, `retro_audited`) appends an immutable row whose `entry_hash`
commits to `prev_hash` plus canonical event fields. Any out-of-band SQL UPDATE or DELETE
breaks downstream hashes and is pinpointed by `verify_audit_chain`.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import AccessLease, AuditLedgerEntry

GENESIS_PREV_HASH = "0" * 64


def compute_scope_digest(
    *,
    role_arn: str,
    ticket_id: str,
    allowed_actions: list[str],
    allowed_resources: list[str],
    duration_minutes: int,
) -> str:
    canonical = json.dumps(
        {
            "role_arn": role_arn,
            "ticket_id": ticket_id,
            "allowed_actions": sorted(allowed_actions),
            "allowed_resources": sorted(allowed_resources),
            "duration_minutes": duration_minutes,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_entry_hash(
    *,
    seq: int,
    prev_hash: str,
    lease_id: str,
    action: str,
    actor: str,
    recorded_at: str,
    scope_digest: str,
    note: str,
) -> str:
    payload = f"{seq}|{prev_hash}|{lease_id}|{action}|{actor}|{recorded_at}|{scope_digest}|{note}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append_audit_block(
    db: Session,
    *,
    lease: AccessLease,
    action: str,
    actor: str,
    note: str,
    at: datetime | None = None,
) -> AuditLedgerEntry:
    ts = (at or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    last_row = db.scalar(select(AuditLedgerEntry).order_by(AuditLedgerEntry.seq.desc()).limit(1))
    next_seq = (last_row.seq + 1) if last_row else 1
    prev_hash = last_row.entry_hash if last_row else GENESIS_PREV_HASH

    s_digest = compute_scope_digest(
        role_arn=lease.role_arn,
        ticket_id=lease.ticket_id,
        allowed_actions=list(lease.allowed_actions or []),
        allowed_resources=list(lease.allowed_resources or ["*"]),
        duration_minutes=int(lease.duration_minutes),
    )
    e_hash = compute_entry_hash(
        seq=next_seq,
        prev_hash=prev_hash,
        lease_id=lease.lease_id,
        action=action,
        actor=actor,
        recorded_at=ts,
        scope_digest=s_digest,
        note=note,
    )
    entry = AuditLedgerEntry(
        seq=next_seq,
        lease_id=lease.lease_id,
        action=action,
        actor=actor,
        recorded_at=ts,
        scope_digest=s_digest,
        note=note,
        prev_hash=prev_hash,
        entry_hash=e_hash,
    )
    db.add(entry)
    db.flush()
    return entry


def verify_audit_chain(db: Session) -> dict[str, Any]:
    rows = list(db.scalars(select(AuditLedgerEntry).order_by(AuditLedgerEntry.seq.asc())).all())
    expected_prev = GENESIS_PREV_HASH
    expected_seq = 1
    blocks_out: list[dict[str, Any]] = []

    for r in rows:
        blocks_out.append(
            {
                "seq": r.seq,
                "lease_id": r.lease_id,
                "action": r.action,
                "actor": r.actor,
                "recorded_at": r.recorded_at,
                "scope_digest": r.scope_digest,
                "note": r.note,
                "prev_hash": r.prev_hash,
                "entry_hash": r.entry_hash,
            }
        )

    for r in rows:
        if r.seq != expected_seq:
            return {
                "valid": False,
                "entry_count": len(rows),
                "head_hash": rows[-1].entry_hash if rows else GENESIS_PREV_HASH,
                "broken_at_seq": r.seq,
                "failure_reason": f"Sequence gap detected: expected block #{expected_seq}, found #{r.seq} (deleted audit row).",
                "recent_blocks": list(reversed(blocks_out[-12:])),
            }
        if r.prev_hash != expected_prev:
            return {
                "valid": False,
                "entry_count": len(rows),
                "head_hash": rows[-1].entry_hash,
                "broken_at_seq": r.seq,
                "failure_reason": f"Broken prev_hash link at block #{r.seq}.",
                "recent_blocks": list(reversed(blocks_out[-12:])),
            }
        recomputed = compute_entry_hash(
            seq=r.seq,
            prev_hash=r.prev_hash,
            lease_id=r.lease_id,
            action=r.action,
            actor=r.actor,
            recorded_at=r.recorded_at,
            scope_digest=r.scope_digest,
            note=r.note,
        )
        if recomputed != r.entry_hash:
            return {
                "valid": False,
                "entry_count": len(rows),
                "head_hash": rows[-1].entry_hash,
                "broken_at_seq": r.seq,
                "failure_reason": f"SHA-256 digest mismatch at block #{r.seq} ({r.lease_id} · {r.action}) — row tampered after write.",
                "recent_blocks": list(reversed(blocks_out[-12:])),
            }
        expected_prev = r.entry_hash
        expected_seq += 1

    return {
        "valid": True,
        "entry_count": len(rows),
        "head_hash": rows[-1].entry_hash if rows else GENESIS_PREV_HASH,
        "broken_at_seq": None,
        "failure_reason": None,
        "recent_blocks": list(reversed(blocks_out[-12:])),
    }
