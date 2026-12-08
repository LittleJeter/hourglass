"""Dual-control JIT lease lifecycle state machine.

Enforced Invariants:
1. Tier-0 and Production-scoped leases strictly forbid self-approval (`approver == requester`).
2. Revoking a lease (`revoke_lease`) immediately invalidates remaining lease validity and synthesizes
   an `AWSRevokeOlderSessions` inline policy, while NEVER auto-closing or mutating `ViolationAlert.status`
   (preserving SOC analyst review integrity).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.database import AccessLease
from app.leases.policies import (
    build_assume_role_cli,
    build_kill_switch_cli,
    build_revoke_older_sessions_policy,
    build_sts_session_policy,
)


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def compute_effective_lease_status(lease: AccessLease, now: datetime | None = None) -> str:
    """Compute live temporal status (`pending`, `active`, `expired`, `revoked`, `denied`)."""
    ref = _ensure_utc(now) or datetime.now(UTC)
    if lease.status in ("revoked", "denied", "pending"):
        return lease.status
    exp = _ensure_utc(lease.expires_at)
    if exp and ref >= exp:
        return "expired"
    return "active"


def serialize_lease(lease: AccessLease, now: datetime | None = None) -> dict[str, Any]:
    ref = _ensure_utc(now) or datetime.now(UTC)
    live_status = compute_effective_lease_status(lease, ref)
    starts = _ensure_utc(lease.starts_at)
    expires = _ensure_utc(lease.expires_at)
    revoked = _ensure_utc(lease.revoked_at)
    requested = _ensure_utc(lease.requested_at) or ref

    remaining_seconds = 0
    if live_status == "active" and expires:
        remaining_seconds = max(0, int((expires - ref).total_seconds()))
    elif live_status == "expired" and expires:
        remaining_seconds = -max(0, int((ref - expires).total_seconds()))

    session_policy = None
    assume_cli = None
    if starts and expires:
        session_policy = build_sts_session_policy(
            lease_id=lease.lease_id,
            ticket_id=lease.ticket_id,
            allowed_actions=lease.allowed_actions or [],
            allowed_resources=lease.allowed_resources or ["*"],
            expires_at=expires,
            allowed_cidrs=lease.allowed_cidrs or None,
            require_mfa=lease.require_mfa,
        )
        assume_cli = build_assume_role_cli(
            lease_id=lease.lease_id,
            role_arn=lease.role_arn,
            principal=lease.principal,
            duration_minutes=lease.duration_minutes,
            session_policy=session_policy,
        )

    kill_cli = None
    if lease.revoke_policy_json:
        kill_cli = build_kill_switch_cli(
            role_name=lease.role_name,
            lease_id=lease.lease_id,
            revoke_policy=lease.revoke_policy_json,
        )

    return {
        "lease_id": lease.lease_id,
        "principal": lease.principal,
        "role_name": lease.role_name,
        "role_arn": lease.role_arn,
        "account_id": lease.account_id,
        "tier": lease.tier,
        "status": live_status,
        "ticket_id": lease.ticket_id,
        "reason": lease.reason,
        "requested_by": lease.requested_by,
        "approved_by": lease.approved_by,
        "duration_minutes": lease.duration_minutes,
        "allowed_actions": lease.allowed_actions or [],
        "allowed_resources": lease.allowed_resources or ["*"],
        "allowed_cidrs": lease.allowed_cidrs or [],
        "require_mfa": lease.require_mfa,
        "requested_at": requested.isoformat(),
        "starts_at": starts.isoformat() if starts else None,
        "expires_at": expires.isoformat() if expires else None,
        "revoked_at": revoked.isoformat() if revoked else None,
        "revoked_by": lease.revoked_by,
        "revocation_reason": lease.revocation_reason,
        "remaining_seconds": remaining_seconds,
        "session_policy_json": session_policy,
        "assume_role_cli": assume_cli,
        "revoke_policy_json": lease.revoke_policy_json,
        "kill_switch_cli": kill_cli,
        "audit_trail": lease.audit_trail or [],
    }


def create_lease_request(
    db: Session,
    *,
    principal: str,
    role_name: str,
    role_arn: str,
    account_id: str = "111122223333",
    tier: str = "tier0_prod",
    ticket_id: str,
    reason: str,
    duration_minutes: int = 60,
    allowed_actions: list[str],
    allowed_resources: list[str] | None = None,
    allowed_cidrs: list[str] | None = None,
    require_mfa: bool = True,
) -> AccessLease:
    if not principal.strip():
        raise ValueError("Requester principal is required")
    if not ticket_id.strip():
        raise ValueError("Incident or change ticket ID is required")
    if duration_minutes < 15 or duration_minutes > 240:
        raise ValueError("Lease duration must be between 15 and 240 minutes")
    if not allowed_actions:
        raise ValueError("At least one scoped IAM action pattern is required")

    now = datetime.now(UTC)
    lid = f"HG-{uuid.uuid4().hex[:6].upper()}"
    lease = AccessLease(
        lease_id=lid,
        principal=principal.strip(),
        role_name=role_name.strip(),
        role_arn=role_arn.strip(),
        account_id=account_id,
        tier=tier,
        status="pending",
        ticket_id=ticket_id.strip(),
        reason=reason.strip() or f"Scoped temporary access for {ticket_id.strip()}",
        requested_by=principal.strip(),
        duration_minutes=duration_minutes,
        allowed_actions=[a.strip() for a in allowed_actions if a.strip()],
        allowed_resources=[r.strip() for r in (allowed_resources or ["*"]) if r.strip()] or ["*"],
        allowed_cidrs=[c.strip() for c in (allowed_cidrs or []) if c.strip()],
        require_mfa=require_mfa,
        requested_at=now,
        audit_trail=[
            {
                "action": "requested",
                "actor": principal.strip(),
                "at": now.isoformat(),
                "note": f"Requested {duration_minutes}m lease under {ticket_id.strip()}",
            }
        ],
    )
    db.add(lease)
    db.commit()
    db.refresh(lease)
    return lease


def approve_lease(
    db: Session,
    *,
    lease_id: str,
    approver: str,
    now: datetime | None = None,
) -> AccessLease:
    lease = db.get(AccessLease, lease_id)
    if not lease:
        raise KeyError(f"Lease '{lease_id}' not found")
    if lease.status != "pending":
        raise ValueError(f"Lease '{lease_id}' cannot be approved from status '{lease.status}'")

    clean_approver = approver.strip()
    if not clean_approver:
        raise ValueError("Approver identity is required")

    # Enforced Invariant: Dual-control separation of duties on production / Tier-0 roles
    if lease.tier in ("tier0_prod", "prod_scoped") and clean_approver.lower() == lease.requested_by.lower():
        raise ValueError(
            f"Dual-control violation: '{clean_approver}' cannot self-approve production lease '{lease_id}'"
        )

    ref = _ensure_utc(now) or datetime.now(UTC)
    lease.status = "active"
    lease.approved_by = clean_approver
    lease.starts_at = ref
    lease.expires_at = ref + timedelta(minutes=lease.duration_minutes)

    trail = list(lease.audit_trail or [])
    trail.append(
        {
            "action": "approved",
            "actor": clean_approver,
            "at": ref.isoformat(),
            "note": f"Dual-control approved until {lease.expires_at.strftime('%H:%M UTC')}",
        }
    )
    lease.audit_trail = trail
    db.commit()
    db.refresh(lease)
    return lease


def deny_lease(
    db: Session,
    *,
    lease_id: str,
    reviewer: str,
    reason: str = "Scope too broad or unverified change window",
) -> AccessLease:
    lease = db.get(AccessLease, lease_id)
    if not lease:
        raise KeyError(f"Lease '{lease_id}' not found")
    if lease.status != "pending":
        raise ValueError(f"Only pending leases can be denied (current: '{lease.status}')")

    now = datetime.now(UTC)
    lease.status = "denied"
    lease.revocation_reason = reason.strip()
    trail = list(lease.audit_trail or [])
    trail.append(
        {
            "action": "denied",
            "actor": reviewer.strip() or "sec.reviewer@acme.io",
            "at": now.isoformat(),
            "note": reason.strip(),
        }
    )
    lease.audit_trail = trail
    db.commit()
    db.refresh(lease)
    return lease


def revoke_lease(
    db: Session,
    *,
    lease_id: str,
    actor: str,
    reason: str = "Emergency SOC kill-switch — invalidating active STS session tokens",
    now: datetime | None = None,
) -> AccessLease:
    """Slam shut an active (or recently expired) lease and mint `AWSRevokeOlderSessions`.

    Invariant: Never touches or auto-resolves `ViolationAlert` rows.
    """
    lease = db.get(AccessLease, lease_id)
    if not lease:
        raise KeyError(f"Lease '{lease_id}' not found")
    if lease.status in ("denied", "revoked"):
        raise ValueError(f"Lease '{lease_id}' is already {lease.status}")

    ref = _ensure_utc(now) or datetime.now(UTC)
    revoke_pol = build_revoke_older_sessions_policy(lease_id=lease.lease_id, cutoff_time=ref)

    lease.status = "revoked"
    lease.revoked_at = ref
    lease.revoked_by = actor.strip() or "soc.oncall@acme.io"
    lease.revocation_reason = reason.strip()
    lease.revoke_policy_json = revoke_pol

    trail = list(lease.audit_trail or [])
    trail.append(
        {
            "action": "revoked_early",
            "actor": lease.revoked_by,
            "at": ref.isoformat(),
            "note": f"{reason.strip()} · AWSRevokeOlderSessions cutoff {ref.strftime('%H:%M:%S UTC')}",
        }
    )
    lease.audit_trail = trail
    db.commit()
    db.refresh(lease)
    return lease
