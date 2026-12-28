"""Deterministic AWS IAM Session Policy, AWSRevokeOlderSessions, and EventBridge revocation builders."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.security import safe_cli_token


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
    is_break_glass: bool = False,
) -> dict[str, Any]:
    """Synthesize an AWS `sts:AssumeRole --policy` Session Policy bounding actions, ARNs, TTL, CIDR, and MFA.

    When `is_break_glass=True`, injects a non-overridable anti-tampering `Deny` guardrail blocking
    audit-log disabling, IAM user/key persistence, and KMS key destruction during unapproved emergency sessions.
    """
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

    statements: list[dict[str, Any]] = [
        {
            "Sid": f"HourglassLease{lease_id.replace('-', '')}",
            "Effect": "Allow",
            "Action": actions_val or ["sts:GetCallerIdentity"],
            "Resource": resources_val or ["*"],
            "Condition": conditions,
        }
    ]
    if is_break_glass:
        statements.append(
            {
                "Sid": "HourglassBreakGlassAntiTamperGuardrail",
                "Effect": "Deny",
                "Action": [
                    "cloudtrail:StopLogging",
                    "cloudtrail:DeleteTrail",
                    "cloudtrail:UpdateTrail",
                    "guardduty:DeleteDetector",
                    "iam:CreateUser",
                    "iam:CreateAccessKey",
                    "iam:DeleteRole",
                    "kms:ScheduleKeyDeletion",
                ],
                "Resource": "*",
            }
        )

    return {
        "Version": "2012-10-17",
        "Statement": statements,
    }


def build_zsp_trust_conversion(*, account_id: str, role_name: str, standing_principals: list[str], max_lease_minutes: int) -> dict[str, Any]:
    """Synthesize Before vs. ZSP-Hardened `AssumeRolePolicyDocument` JSON and Terraform HCL."""
    import json

    standing_arns = [
        f"arn:aws:iam::{account_id}:user/{p.split('@')[0]}" for p in standing_principals
    ]
    before_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "LegacyStandingHumanAndBotTrust",
                "Effect": "Allow",
                "Principal": {"AWS": standing_arns or [f"arn:aws:iam::{account_id}:root"]},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    after_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "HourglassZeroStandingPrivilegeBrokerOnly",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account_id}:role/HourglassJITBrokerRole"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
                "Condition": {
                    "Bool": {"aws:MultiFactorAuthPresent": "true"},
                    "StringLike": {"aws:RequestTag/HourglassLeaseId": "HG-*"},
                },
            }
        ],
    }
    max_sec = max(900, min(max_lease_minutes * 60, 14400))
    hcl = (
        f'resource "aws_iam_role" "{role_name.lower()}" {{\n'
        f'  name                 = "{role_name}"\n'
        f"  max_session_duration = {max_sec}\n"
        f"  assume_role_policy   = jsonencode({json.dumps(after_trust, indent=2)})\n"
        f"}}\n"
    )
    return {
        "before_trust_json": before_trust,
        "after_trust_json": after_trust,
        "terraform_hcl": hcl,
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
        f"aws sts assume-role --role-arn {safe_cli_token(role_arn)} "
        f"--role-session-name {safe_cli_token(safe_session)} "
        f"--duration-seconds {duration_sec} "
        f"--policy {safe_cli_token(compact_policy)}"
    )


def build_kill_switch_cli(*, role_name: str, lease_id: str, revoke_policy: dict[str, Any]) -> str:
    import json

    compact = json.dumps(revoke_policy, separators=(",", ":"))
    return (
        f"aws iam put-role-policy --role-name {safe_cli_token(role_name)} "
        f"--policy-name {safe_cli_token(f'HourglassRevoke-{lease_id}')} "
        f"--policy-document {safe_cli_token(compact)}"
    )
