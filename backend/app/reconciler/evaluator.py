"""Deterministic 6-State Temporal & Scope Reconciler.

Grades every privileged CloudTrail event against all JIT leases for `(principal, role)`:
  - COVERED_BY_LEASE       : Inside `[starts_at, cutoff]`, action & ARN in scope, CIDR & MFA satisfied.
  - BOUNDARY_CLOCK_SKEW    : `< 60s` past natural lease expiration with in-scope action/ARN/context (non-paging).
  - POST_EXPIRY_DRIFT      : Executed `>= 60s` after lease expiration, after early revocation, or out-of-scope post-cutoff.
  - PRE_ACTIVATION_CALL    : Executed `-delta_seconds` prior to a scheduled lease start window.
  - SCOPE_VIOLATION        : Inside active lease window, but action or target ARN escapes lease scope.
  - CONTEXT_DRIFT          : Inside active window & scope, but source IP escapes CIDR or MFA is false.
  - UNAPPROVED_SHADOW_ADMIN: Zero approved/historical JIT lease exists for `(principal, role)`.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from typing import Any

from app.database import AccessLease

CLOCK_SKEW_GRACE_SECONDS = 60


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _matches_action(patterns: list[str], action: str) -> bool:
    al = action.lower()
    return any(fnmatchcase(al, p.lower()) for p in patterns)


def _matches_resource(patterns: list[str], resource_arn: str) -> bool:
    if not patterns or "*" in patterns:
        return True
    return any(p == "*" or fnmatchcase(resource_arn, p) for p in patterns)


def _ip_in_cidrs(source_ip: str | None, cidrs: list[str]) -> tuple[bool, bool]:
    """Return `(is_valid_ip, in_allowed_cidr)`."""
    if not cidrs:
        return True, True
    if not source_ip:
        return False, False
    try:
        addr = ipaddress.ip_address(source_ip)
    except ValueError:
        # e.g., "AWS Internal" or service DNS name
        return False, False

    for raw in cidrs:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            if addr in net:
                return True, True
        except ValueError:
            if source_ip == raw:
                return True, True
    return True, False


def _grade_context_assurance(ev: dict[str, Any]) -> str:
    """Invariant: Missing MFA or non-IP source telemetry is never reported as verified assurance."""
    if ev.get("mfa_authenticated") is None:
        return "unverified_context"
    src = ev.get("source_ip")
    if not src:
        return "unverified_context"
    try:
        ipaddress.ip_address(src)
    except ValueError:
        return "unverified_context"
    return "verified"


def reconcile_event(ev: dict[str, Any], leases: list[AccessLease]) -> dict[str, Any]:
    """Evaluate normalized event `ev` against `leases` and return verdict metadata."""
    ev_time = _utc(ev["event_time"]) or datetime.now(UTC)
    context_assurance = _grade_context_assurance(ev)

    matching_role_leases = [
        ls
        for ls in leases
        if ls.principal.lower() == ev["principal"].lower()
        and (ls.role_arn == ev["role_arn"] or ls.role_name == ev["role_name"])
    ]

    if not matching_role_leases:
        return {
            "verdict": "UNAPPROVED_SHADOW_ADMIN",
            "verdict_reason": (
                f"No JIT lease exists for '{ev['principal']}' on '{ev['role_name']}' — "
                "privileged call executed via standing/shadow IAM assignment."
            ),
            "context_assurance": context_assurance,
            "matched_lease_id": None,
            "delta_seconds": 0,
        }

    # Separate approved/timed leases from pending/denied-only leases
    timed_leases = [
        ls for ls in matching_role_leases if ls.starts_at is not None and ls.expires_at is not None
    ]
    if not timed_leases:
        pending_or_denied = matching_role_leases[0]
        return {
            "verdict": "UNAPPROVED_SHADOW_ADMIN",
            "verdict_reason": (
                f"Privileged call executed while lease {pending_or_denied.lease_id} "
                f"({pending_or_denied.ticket_id}) was '{pending_or_denied.status}' (not approved)."
            ),
            "context_assurance": context_assurance,
            "matched_lease_id": pending_or_denied.lease_id,
            "delta_seconds": 0,
        }

    # 1. Check leases whose active window `[starts_at, effective_end]` covers `ev_time`
    in_window: list[AccessLease] = []
    post_cutoff: list[tuple[int, AccessLease, bool]] = []  # (delta_sec, lease, was_revoked)
    pre_window: list[tuple[int, AccessLease]] = []

    for ls in timed_leases:
        st = _utc(ls.starts_at)
        ex = _utc(ls.expires_at)
        rv = _utc(ls.revoked_at)
        assert st is not None and ex is not None
        effective_end = min(ex, rv) if rv else ex

        if st <= ev_time <= effective_end:
            in_window.append(ls)
        elif ev_time > effective_end:
            was_rev = bool(rv and rv <= ex and ev_time > rv)
            post_cutoff.append((int((ev_time - effective_end).total_seconds()), ls, was_rev))
        elif ev_time < st:
            pre_window.append((int((st - ev_time).total_seconds()), ls))

    if in_window:
        # Evaluate scope & context against the active lease
        ls = in_window[0]
        act_ok = _matches_action(ls.allowed_actions or [], ev["action"])
        res_ok = _matches_resource(ls.allowed_resources or ["*"], ev["resource_arn"])
        if not act_ok or not res_ok:
            why = (
                f"Action '{ev['action']}' is outside approved actions {ls.allowed_actions}"
                if not act_ok
                else f"Resource '{ev['resource_arn']}' is outside approved scope {ls.allowed_resources}"
            )
            return {
                "verdict": "SCOPE_VIOLATION",
                "verdict_reason": f"Inside active lease {ls.lease_id} ({ls.ticket_id}), but {why}.",
                "context_assurance": context_assurance,
                "matched_lease_id": ls.lease_id,
                "delta_seconds": 0,
            }

        valid_ip, cidr_ok = _ip_in_cidrs(ev.get("source_ip"), ls.allowed_cidrs or [])
        if ls.allowed_cidrs and not cidr_ok:
            ip_note = (
                f"source IP '{ev.get('source_ip')}' is outside approved CIDR {ls.allowed_cidrs}"
                if valid_ip
                else f"source IP '{ev.get('source_ip') or 'missing'}' could not be verified against CIDR {ls.allowed_cidrs}"
            )
            return {
                "verdict": "CONTEXT_DRIFT",
                "verdict_reason": f"Lease {ls.lease_id} matched action/ARN scope, but {ip_note}.",
                "context_assurance": context_assurance,
                "matched_lease_id": ls.lease_id,
                "delta_seconds": 0,
            }

        if ls.require_mfa and ev.get("mfa_authenticated") is False:
            return {
                "verdict": "CONTEXT_DRIFT",
                "verdict_reason": (
                    f"Lease {ls.lease_id} requires MFA-authenticated session, "
                    "but CloudTrail recorded mfaAuthenticated=false."
                ),
                "context_assurance": context_assurance,
                "matched_lease_id": ls.lease_id,
                "delta_seconds": 0,
            }

        return {
            "verdict": "COVERED_BY_LEASE",
            "verdict_reason": (
                f"Authorized by active lease {ls.lease_id} ({ls.ticket_id}, approved by {ls.approved_by})."
            ),
            "context_assurance": context_assurance,
            "matched_lease_id": ls.lease_id,
            "delta_seconds": 0,
        }

    if post_cutoff:
        post_cutoff.sort(key=lambda x: x[0])
        delta_sec, ls, was_rev = post_cutoff[0]

        # Distributed Clock-Skew & Boundary Grace Check (< 60s after natural expiration AND in-scope):
        # Note: Early emergency revocation NEVER grants clock-skew grace.
        act_ok = _matches_action(ls.allowed_actions or [], ev["action"])
        res_ok = _matches_resource(ls.allowed_resources or ["*"], ev["resource_arn"])
        _, cidr_ok = _ip_in_cidrs(ev.get("source_ip"), ls.allowed_cidrs or [])
        mfa_ok = not (ls.require_mfa and ev.get("mfa_authenticated") is False)
        if (
            not was_rev
            and 0 < delta_sec < CLOCK_SKEW_GRACE_SECONDS
            and act_ok
            and res_ok
            and cidr_ok
            and mfa_ok
        ):
            return {
                "verdict": "BOUNDARY_CLOCK_SKEW",
                "verdict_reason": (
                    f"Executed +{delta_sec}s past lease {ls.lease_id} cutoff (within "
                    f"{CLOCK_SKEW_GRACE_SECONDS}s distributed clock-skew grace window; action & ARN in scope — non-paging)."
                ),
                "context_assurance": context_assurance,
                "matched_lease_id": ls.lease_id,
                "delta_seconds": delta_sec,
            }

        mins = max(1, round(delta_sec / 60))
        token_issued = _utc(ev.get("session_issued_at"))
        rv = _utc(ls.revoked_at)
        replay_note = ""
        if was_rev and token_issued and rv and token_issued < rv:
            replay_note = " using a cached STS token minted prior to revocation"
        reason = (
            f"Executed +{mins}m ({delta_sec}s) after lease {ls.lease_id} ({ls.ticket_id}) was "
            f"{'emergency-revoked' if was_rev else 'expired'}{replay_note}."
        )
        return {
            "verdict": "POST_EXPIRY_DRIFT",
            "verdict_reason": reason,
            "context_assurance": context_assurance,
            "matched_lease_id": ls.lease_id,
            "delta_seconds": delta_sec,
        }

    pre_window.sort(key=lambda x: x[0])
    delta_sec, ls = pre_window[0]
    mins = max(1, round(delta_sec / 60))
    return {
        "verdict": "PRE_ACTIVATION_CALL",
        "verdict_reason": (
            f"Executed {mins}m ({delta_sec}s) BEFORE scheduled start of lease {ls.lease_id} ({ls.ticket_id})."
        ),
        "context_assurance": context_assurance,
        "matched_lease_id": ls.lease_id,
        "delta_seconds": -delta_sec,
    }
