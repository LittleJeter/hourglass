"""Replay-protected HMAC-SHA256 webhook & ChatOps payload builders + verifier.

Follows the standard `v0:<unix_timestamp>:<raw_json_body>` signing construction used by
Slack Block Kit interactive callbacks and SOAR/PagerDuty webhooks so spoofed or replayed (>300s)
approval/alert requests are deterministically rejected.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

from app.config import settings

DEMO_WEBHOOK_SECRET = "hg_whsec_local_portfolio_signing_key_v1"


def _resolve_webhook_secret(explicit: str | None) -> str:
    if explicit:
        return explicit
    if settings.webhook_secret.strip():
        return settings.webhook_secret.strip()
    if settings.env.lower() == "production":
        raise RuntimeError("HOURGLASS_WEBHOOK_SECRET must be set in production mode")
    return DEMO_WEBHOOK_SECRET


def sign_webhook_payload(
    payload: dict[str, Any],
    *,
    secret: str | None = None,
    timestamp: int | None = None,
) -> dict[str, Any]:
    resolved_secret = _resolve_webhook_secret(secret)
    ts = int(timestamp if timestamp is not None else time.time())
    canonical_body = json.dumps(payload, separators=(",", ":"), sort_keys=False)
    base_string = f"v0:{ts}:{canonical_body}".encode()
    digest = hmac.new(resolved_secret.encode(), base_string, hashlib.sha256).hexdigest()
    signature = f"v0={digest}"
    return {
        "headers": {
            "Content-Type": "application/json",
            "X-Hourglass-Timestamp": str(ts),
            "X-Hourglass-Signature-256": signature,
            "X-Hourglass-Replay-Window": "300s",
        },
        "signing_scheme": "HMAC-SHA256(secret, 'v0:' + timestamp + ':' + raw_body)",
        "body": payload,
    }


def verify_webhook_signature(
    *,
    raw_body: str,
    timestamp: int,
    signature: str,
    secret: str | None = None,
    now_epoch: int | None = None,
    max_skew_seconds: int = 300,
) -> tuple[bool, str]:
    resolved_secret = _resolve_webhook_secret(secret)
    ref = int(now_epoch if now_epoch is not None else time.time())
    if abs(ref - int(timestamp)) > max_skew_seconds:
        return False, f"Timestamp skew {abs(ref - int(timestamp))}s exceeds {max_skew_seconds}s replay window"
    expected_digest = hmac.new(
        resolved_secret.encode(),
        f"v0:{timestamp}:{raw_body}".encode(),
        hashlib.sha256,
    ).hexdigest()
    expected_sig = f"v0={expected_digest}"
    if not hmac.compare_digest(expected_sig, signature):
        return False, "HMAC-SHA256 signature mismatch"
    return True, "Verified"


def build_chatops_lease_webhook(lease_dict: dict[str, Any]) -> dict[str, Any]:
    payload = {
        "type": "hourglass.lease.approval_request",
        "callback_id": f"dual_control::{lease_dict['lease_id']}",
        "lease_id": lease_dict["lease_id"],
        "ticket_id": lease_dict["ticket_id"],
        "requester": lease_dict["principal"],
        "role_arn": lease_dict["role_arn"],
        "duration_minutes": lease_dict["duration_minutes"],
        "is_break_glass": lease_dict.get("is_break_glass", False),
        "slack_blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"Hourglass JIT Request {lease_dict['lease_id']} ({lease_dict['ticket_id']})",
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Requester:* `{lease_dict['principal']}`\n"
                        f"*Target Role:* `{lease_dict['role_name']}` ({lease_dict['duration_minutes']}m TTL)\n"
                        f"*Actions:* `{', '.join(lease_dict['allowed_actions'])}`\n"
                        f"*Constraint:* Dual-control enforced (`approver != {lease_dict['principal']}`)"
                    ),
                },
            },
            {
                "type": "actions",
                "elements": [
                    {"type": "button", "style": "primary", "text": {"type": "plain_text", "text": "Co-Sign & Mint STS Policy"}, "action_id": "approve_lease"},
                    {"type": "button", "style": "danger", "text": {"type": "plain_text", "text": "Deny Request"}, "action_id": "deny_lease"},
                ],
            },
        ],
    }
    return sign_webhook_payload(payload)


def build_soar_alert_webhook(alert_dict: dict[str, Any]) -> dict[str, Any]:
    payload = {
        "routing_key": "hourglass-soc-temporal-detections",
        "event_action": "trigger",
        "dedup_key": f"hourglass-alert-{alert_dict['id']}-{alert_dict['event_id']}",
        "payload": {
            "summary": f"[{alert_dict['rule_id']}] {alert_dict['rule_name']} — {alert_dict['principal']} ({alert_dict['verdict']})",
            "severity": alert_dict["severity"],
            "source": "hourglass-temporal-reconciler",
            "timestamp": alert_dict["event_time"],
            "custom_details": {
                "verdict": alert_dict["verdict"],
                "principal": alert_dict["principal"],
                "role_arn": alert_dict["role_arn"],
                "action": alert_dict["action"],
                "resource_arn": alert_dict["resource_arn"],
                "delta_seconds": alert_dict["delta_seconds"],
                "mitre_technique": alert_dict["mitre_technique"],
                "kill_switch_cli": alert_dict["remediation_cli"],
            },
        },
    }
    return sign_webhook_payload(payload)
