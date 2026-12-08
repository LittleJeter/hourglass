"""Deterministic AWS IAM Session Policy, AWSRevokeOlderSessions, and EventBridge revocation builders."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any


def _iso_z(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_sts_session_policy(
    *,
    lease_id: str,
    ticket_id: str,
    allowed_actions: list[str],
    allowed_resources: list[str],
    expires_at: datetime,
    allowed_cidrs: list[str] | None = None,
    require_mfa: bool = True,
) -> dict[str, Any]:
    """Synthesize an AWS `sts:AssumeRole --policy` Session Policy bounding actions, ARNs, TTL, CIDR, and MFA."""
    conditions: dict[str, Any] = {
        "DateLessThan": {"aws:CurrentTime": _iso_z(expires_at)},
    }
    if allowed_cidrs:
        conditions["IpAddress"] = {
            "aws:SourceIp": allowed_cidrs[0] if len(allowed_cidrs) == 1 else list(allowed_cidrs)
        }
    if require_mfa:
        conditions["BoolIfExists"] = {"aws:MultiFactorAuthPresent": "true"}

    actions_val: str | list[str] = (
        allowed_actions[0] if len(allowed_actions) == 1 else list(allowed_actions)
    )
    resources_val: str | list[str] = (
        allowed_resources[0] if len(allowed_resources) == 1 else list(allowed_resources)
    )

    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": f"HourglassLease{lease_id.replace('-', '')}",
                "Effect": "Allow",
                "Action": actions_val or ["sts:GetCallerIdentity"],
                "Resource": resources_val or ["*"],
                "Condition": conditions,
            }
        ],
    }


def build_revoke_older_sessions_policy(*, lease_id: str, cutoff_time: datetime) -> dict[str, Any]:
    """Synthesize AWS's canonical `AWSRevokeOlderSessions` inline Deny policy to invalidate pre-cutoff STS tokens."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": f"HourglassRevokeTokensBefore{lease_id.replace('-', '')}",
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "DateLessThan": {
                        "aws:TokenIssueTime": _iso_z(cutoff_time),
                    }
                },
            }
        ],
    }


def build_assume_role_cli(
    *,
    lease_id: str,
    role_arn: str,
    principal: str,
    duration_minutes: int,
    session_policy: dict[str, Any],
) -> str:
    import json

    duration_sec = max(900, min(duration_minutes * 60, 14400))
    compact_policy = json.dumps(session_policy, separators=(",", ":"))
    safe_session = f"{lease_id}-{principal.split('@')[0]}"[:64]
    return (
        f"aws sts assume-role --role-arn {role_arn} "
        f"--role-session-name {safe_session} "
        f"--duration-seconds {duration_sec} "
        f"--policy '{compact_policy}'"
    )


def build_kill_switch_cli(*, role_name: str, lease_id: str, revoke_policy: dict[str, Any]) -> str:
    import json

    compact = json.dumps(revoke_policy, separators=(",", ":"))
    return (
        f"aws iam put-role-policy --role-name {role_name} "
        f"--policy-name HourglassRevoke-{lease_id} "
        f"--policy-document '{compact}'"
    )
