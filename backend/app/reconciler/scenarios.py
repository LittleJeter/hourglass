"""Four pre-seeded operational & attack scenarios anchored relative to current UTC time so live
swimlanes, countdown passes, and post-expiry drift deltas render naturally at any wall-clock hour.

Scenarios:
  1. incident_drift_mix            -> Default showcase (active clean lease, post-expiry lingering STS session,
                                      mid-lease scope + IP escape, zero-lease shadow admin, + 1 pending request)
  2. post_revocation_token_replay  -> Emergency-revoked lease where cached STS credentials continue firing
  3. audit_tampering_under_lease   -> Valid break-glass lease used to call cloudtrail:StopLogging (HG-DET-010)
  4. approved_maintenance_baseline -> 100% in-window, in-scope operations (0 violations / 0 alerts)
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

ACCT = "111122223333"


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ct_event(
    *,
    event_id: str,
    at: datetime,
    principal: str,
    role_name: str,
    event_source: str,
    event_name: str,
    request_parameters: dict[str, Any] | None = None,
    resource_arn: str | None = None,
    source_ip: str = "198.51.100.24",
    mfa: bool | None = True,
    token_issued_at: datetime | None = None,
    delivered_at: datetime | None = None,
    read_only: bool = False,
) -> dict[str, Any]:
    attrs: dict[str, Any] = {}
    if mfa is not None:
        attrs["mfaAuthenticated"] = "true" if mfa else "false"
    if token_issued_at is not None:
        attrs["creationDate"] = _iso(token_issued_at)

    rec: dict[str, Any] = {
        "eventVersion": "1.09",
        "eventID": event_id,
        "eventTime": _iso(at),
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": source_ip,
        "userAgent": "aws-cli/2.17.0 Python/3.12",
        "readOnly": read_only,
        "recipientAccountId": ACCT,
        "requestParameters": request_parameters or {},
        "userIdentity": {
            "type": "AssumedRole",
            "accountId": ACCT,
            "arn": f"arn:aws:sts::{ACCT}:assumed-role/{role_name}/{principal}",
            "sessionContext": {
                "attributes": attrs,
                "sessionIssuer": {
                    "type": "Role",
                    "userName": role_name,
                    "arn": f"arn:aws:iam::{ACCT}:role/{role_name}",
                },
            },
        },
    }
    if resource_arn:
        rec["resources"] = [{"ARN": resource_arn, "accountId": ACCT}]
    if delivered_at is not None:
        rec["eventDeliveryTime"] = _iso(delivered_at)
    return rec


def default_role_postures() -> list[dict[str, Any]]:
    return [
        {
            "role_arn": f"arn:aws:iam::{ACCT}:role/ProdDatabaseBreakGlass",
            "role_name": "ProdDatabaseBreakGlass",
            "account_id": ACCT,
            "tier": "tier0_prod",
            "access_model": "jit_enforced",
            "standing_principals": [],
            "max_lease_minutes": 60,
            "requires_dual_control": True,
            "recommended_fix": "Aligned — 0 standing principals; max 60m STS session with SessionPolicy.",
        },
        {
            "role_arn": f"arn:aws:iam::{ACCT}:role/ProdOpsDiagnosticsRole",
            "role_name": "ProdOpsDiagnosticsRole",
            "account_id": ACCT,
            "tier": "prod_scoped",
            "access_model": "jit_enforced",
            "standing_principals": [],
            "max_lease_minutes": 90,
            "requires_dual_control": True,
            "recommended_fix": "Aligned — JIT-only access gated by VPN CIDR 198.51.100.0/24.",
        },
        {
            "role_arn": f"arn:aws:iam::{ACCT}:role/ProdPaymentsKMSAdmin",
            "role_name": "ProdPaymentsKMSAdmin",
            "account_id": ACCT,
            "tier": "tier0_prod",
            "access_model": "standing_bypass_risk",
            "standing_principals": ["dev.jordan@acme.io", "legacy-ci-deployer"],
            "max_lease_minutes": 45,
            "requires_dual_control": True,
            "recommended_fix": (
                "Remove direct AssumeRole trust for dev.jordan@acme.io and legacy-ci-deployer; "
                "require Hourglass brokered SessionPolicy tags."
            ),
        },
        {
            "role_arn": f"arn:aws:iam::{ACCT}:role/ProdIAMIncidentResponder",
            "role_name": "ProdIAMIncidentResponder",
            "account_id": ACCT,
            "tier": "tier0_prod",
            "access_model": "jit_enforced",
            "standing_principals": [],
            "max_lease_minutes": 60,
            "requires_dual_control": True,
            "recommended_fix": "Aligned — Dual-control SOC lead approval enforced.",
        },
        {
            "role_arn": f"arn:aws:iam::{ACCT}:role/ProdECSReleaseRole",
            "role_name": "ProdECSReleaseRole",
            "account_id": ACCT,
            "tier": "prod_scoped",
            "access_model": "standing_bypass_risk",
            "standing_principals": ["ops-legacy-bastion"],
            "max_lease_minutes": 120,
            "requires_dual_control": True,
            "recommended_fix": "Detach ops-legacy-bastion standing trust and migrate releases to JIT change windows.",
        },
    ]


def build_incident_drift_mix(anchor: datetime) -> dict[str, Any]:
    t = anchor.replace(second=0, microsecond=0)
    return {
        "leases": [
            # 1. Active clean lease (38m remaining right now)
            {
                "lease_id": "HG-208",
                "principal": "sre.priya@acme.io",
                "role_name": "ProdECSReleaseRole",
                "role_arn": f"arn:aws:iam::{ACCT}:role/ProdECSReleaseRole",
                "account_id": ACCT,
                "tier": "prod_scoped",
                "status": "active",
                "ticket_id": "CHG-1142",
                "reason": "Roll out checkout-service hotfix v2.14.3 during approved window",
                "requested_by": "sre.priya@acme.io",
                "approved_by": "lead.marcus@acme.io",
                "duration_minutes": 60,
                "allowed_actions": ["ecs:UpdateService", "ecs:Describe*", "logs:FilterLogEvents"],
                "allowed_resources": [f"arn:aws:ecs:us-east-1:{ACCT}:service/prod-checkout*"],
                "allowed_cidrs": ["198.51.100.0/24"],
                "require_mfa": True,
                "requested_at": t - timedelta(minutes=26),
                "starts_at": t - timedelta(minutes=22),
                "expires_at": t + timedelta(minutes=38),
                "audit_trail": [
                    {"action": "requested", "actor": "sre.priya@acme.io", "at": _iso(t - timedelta(minutes=26)), "note": "Requested 60m lease under CHG-1142"},
                    {"action": "approved", "actor": "lead.marcus@acme.io", "at": _iso(t - timedelta(minutes=22)), "note": "Dual-control approved"},
                ],
            },
            # 2. Expired SEV-1 break-glass lease where cached STS token kept running +14m after expiry & awaits retro-audit!
            {
                "lease_id": "HG-204",
                "principal": "sre.maya@acme.io",
                "role_name": "ProdDatabaseBreakGlass",
                "role_arn": f"arn:aws:iam::{ACCT}:role/ProdDatabaseBreakGlass",
                "account_id": ACCT,
                "tier": "tier0_prod",
                "status": "expired",
                "ticket_id": "INC-4821",
                "reason": "SEV-1 emergency RDS parameter tuning for orders-primary replication lag",
                "requested_by": "sre.maya@acme.io",
                "approved_by": "SEV1-BREAK-GLASS-OVERRIDE",
                "duration_minutes": 15,
                "allowed_actions": ["rds:ModifyDBInstance", "rds:Describe*", "rds:RebootDBInstance"],
                "allowed_resources": [f"arn:aws:rds:us-east-1:{ACCT}:db:orders-primary"],
                "allowed_cidrs": ["198.51.100.0/24"],
                "require_mfa": True,
                "is_break_glass": True,
                "retro_audit_status": "pending_retro_audit",
                "requested_at": t - timedelta(minutes=44),
                "starts_at": t - timedelta(minutes=43),
                "expires_at": t - timedelta(minutes=28),
                "audit_trail": [
                    {"action": "break_glass_activated", "actor": "sre.maya@acme.io", "at": _iso(t - timedelta(minutes=43)), "note": "SEV-1 15m emergency break-glass override activated; mandatory peer retro-audit queued"},
                    {"action": "expired", "actor": "system.hourglass", "at": _iso(t - timedelta(minutes=28)), "note": "15m break-glass TTL elapsed"},
                ],
            },
            # 3. Active lease currently being abused out-of-scope AND from external IP!
            {
                "lease_id": "HG-207",
                "principal": "db.carlos@acme.io",
                "role_name": "ProdOpsDiagnosticsRole",
                "role_arn": f"arn:aws:iam::{ACCT}:role/ProdOpsDiagnosticsRole",
                "account_id": ACCT,
                "tier": "prod_scoped",
                "status": "active",
                "ticket_id": "INC-4890",
                "reason": "Read-only query latency triage on orders-readonly DynamoDB table",
                "requested_by": "db.carlos@acme.io",
                "approved_by": "sec.elena@acme.io",
                "duration_minutes": 60,
                "allowed_actions": ["dynamodb:Query", "dynamodb:GetItem", "dynamodb:DescribeTable"],
                "allowed_resources": [f"arn:aws:dynamodb:us-east-1:{ACCT}:table/orders-readonly"],
                "allowed_cidrs": ["198.51.100.0/24"],
                "require_mfa": True,
                "requested_at": t - timedelta(minutes=38),
                "starts_at": t - timedelta(minutes=34),
                "expires_at": t + timedelta(minutes=26),
                "audit_trail": [
                    {"action": "requested", "actor": "db.carlos@acme.io", "at": _iso(t - timedelta(minutes=38)), "note": "Requested 60m read-only diagnostics lease"},
                    {"action": "approved", "actor": "sec.elena@acme.io", "at": _iso(t - timedelta(minutes=34)), "note": "Approved for orders-readonly from corporate VPN"},
                ],
            },
            # 4. Pending Tier-0 request awaiting dual-control approval right now
            {
                "lease_id": "HG-209",
                "principal": "sec.elena@acme.io",
                "role_name": "ProdIAMIncidentResponder",
                "role_arn": f"arn:aws:iam::{ACCT}:role/ProdIAMIncidentResponder",
                "account_id": ACCT,
                "tier": "tier0_prod",
                "status": "pending",
                "ticket_id": "INC-4905",
                "reason": "Quarantine compromised contractor keys and audit recent role trusts",
                "requested_by": "sec.elena@acme.io",
                "approved_by": None,
                "duration_minutes": 45,
                "allowed_actions": ["iam:UpdateAccessKey", "iam:List*", "iam:Get*"],
                "allowed_resources": [f"arn:aws:iam::{ACCT}:user/*"],
                "allowed_cidrs": ["198.51.100.0/24"],
                "require_mfa": True,
                "requested_at": t - timedelta(minutes=5),
                "starts_at": None,
                "expires_at": None,
                "audit_trail": [
                    {"action": "requested", "actor": "sec.elena@acme.io", "at": _iso(t - timedelta(minutes=5)), "note": "Awaiting dual-control peer approval"},
                ],
            },
        ],
        "events": [
            # In-window clean call on HG-204 (36m ago, inside [t-43m, t-28m])
            _ct_event(
                event_id="evt-maya-inwin-01",
                at=t - timedelta(minutes=36),
                principal="sre.maya@acme.io",
                role_name="ProdDatabaseBreakGlass",
                event_source="rds.amazonaws.com",
                event_name="ModifyDBInstance",
                request_parameters={"dBInstanceIdentifier": "orders-primary"},
                token_issued_at=t - timedelta(minutes=42),
            ),
            # Sub-minute (+22s) in-scope final RDS status poll delivered 7m late via CloudTrail batch lag -> BOUNDARY_CLOCK_SKEW (non-paging!)
            _ct_event(
                event_id="evt-maya-skew-01",
                at=t - timedelta(minutes=28) + timedelta(seconds=22),
                principal="sre.maya@acme.io",
                role_name="ProdDatabaseBreakGlass",
                event_source="rds.amazonaws.com",
                event_name="DescribeDBInstances",
                request_parameters={"dBInstanceIdentifier": "orders-primary"},
                token_issued_at=t - timedelta(minutes=42),
                delivered_at=t - timedelta(minutes=21),
                read_only=True,
            ),
            # POST-EXPIRY lingering STS token calls on HG-204 (+14m after expiry!)
            _ct_event(
                event_id="evt-maya-postexp-02",
                at=t - timedelta(minutes=14),
                principal="sre.maya@acme.io",
                role_name="ProdDatabaseBreakGlass",
                event_source="rds.amazonaws.com",
                event_name="CreateDBSnapshot",
                request_parameters={"dBInstanceIdentifier": "orders-primary", "dBSnapshotIdentifier": "orders-dump-ext"},
                token_issued_at=t - timedelta(minutes=86),
            ),
            # In-window clean call on HG-207 (28m ago)
            _ct_event(
                event_id="evt-carlos-inwin-01",
                at=t - timedelta(minutes=28),
                principal="db.carlos@acme.io",
                role_name="ProdOpsDiagnosticsRole",
                event_source="dynamodb.amazonaws.com",
                event_name="Query",
                request_parameters={"tableName": "orders-readonly"},
                source_ip="198.51.100.44",
                read_only=True,
            ),
            # Mid-lease CONTEXT DRIFT (external IP 45.83.12.9 on approved resource!)
            _ct_event(
                event_id="evt-carlos-ipdrift-02",
                at=t - timedelta(minutes=19),
                principal="db.carlos@acme.io",
                role_name="ProdOpsDiagnosticsRole",
                event_source="dynamodb.amazonaws.com",
                event_name="Query",
                request_parameters={"tableName": "orders-readonly"},
                source_ip="45.83.12.9",
                read_only=True,
            ),
            # Mid-lease SCOPE VIOLATION (unauthorized customer-pii-vault + iam:CreateAccessKey!)
            _ct_event(
                event_id="evt-carlos-scope-03",
                at=t - timedelta(minutes=11),
                principal="db.carlos@acme.io",
                role_name="ProdOpsDiagnosticsRole",
                event_source="iam.amazonaws.com",
                event_name="CreateAccessKey",
                request_parameters={"userName": "legacy-ci-deployer"},
                source_ip="45.83.12.9",
            ),
            # ZERO-LEASE Shadow Admin (dev.jordan@acme.io bypassing JIT on standing role ProdPaymentsKMSAdmin)
            _ct_event(
                event_id="evt-jordan-shadow-01",
                at=t - timedelta(minutes=16),
                principal="dev.jordan@acme.io",
                role_name="ProdPaymentsKMSAdmin",
                event_source="kms.amazonaws.com",
                event_name="Decrypt",
                request_parameters={"keyId": "alias/prod-cardholder-vault"},
                source_ip="203.0.113.77",
                mfa=None,  # Missing MFA telemetry -> unverified_context!
            ),
            _ct_event(
                event_id="evt-jordan-shadow-02",
                at=t - timedelta(minutes=15),
                principal="dev.jordan@acme.io",
                role_name="ProdPaymentsKMSAdmin",
                event_source="secretsmanager.amazonaws.com",
                event_name="GetSecretValue",
                request_parameters={"secretId": "prod/stripe/settlement-master-key"},
                source_ip="203.0.113.77",
                mfa=None,
                read_only=True,
            ),
            # Clean active calls on HG-208 (sre.priya@acme.io)
            _ct_event(
                event_id="evt-priya-clean-01",
                at=t - timedelta(minutes=15),
                principal="sre.priya@acme.io",
                role_name="ProdECSReleaseRole",
                event_source="ecs.amazonaws.com",
                event_name="UpdateService",
                request_parameters={"cluster": "prod-checkout", "service": "checkout-api"},
                source_ip="198.51.100.18",
            ),
        ],
    }


def build_post_revocation_token_replay(anchor: datetime) -> dict[str, Any]:
    t = anchor.replace(second=0, microsecond=0)
    revoked_at = t - timedelta(minutes=18)
    return {
        "leases": [
            {
                "lease_id": "HG-301",
                "principal": "contractor.alex@acme.io",
                "role_name": "ProdDatabaseBreakGlass",
                "role_arn": f"arn:aws:iam::{ACCT}:role/ProdDatabaseBreakGlass",
                "account_id": ACCT,
                "tier": "tier0_prod",
                "status": "revoked",
                "ticket_id": "CHG-1108",
                "reason": "Temporary schema migration validation",
                "requested_by": "contractor.alex@acme.io",
                "approved_by": "lead.marcus@acme.io",
                "duration_minutes": 90,
                "allowed_actions": ["rds:Describe*", "rds:ModifyDBInstance"],
                "allowed_resources": [f"arn:aws:rds:us-east-1:{ACCT}:db:orders-primary"],
                "allowed_cidrs": ["198.51.100.0/24"],
                "require_mfa": True,
                "requested_at": t - timedelta(minutes=52),
                "starts_at": t - timedelta(minutes=48),
                "expires_at": t + timedelta(minutes=42),
                "revoked_at": revoked_at,
                "revoked_by": "soc.oncall@acme.io",
                "revocation_reason": "Change aborted early — revoked lease before original 90m TTL",
                "audit_trail": [
                    {"action": "requested", "actor": "contractor.alex@acme.io", "at": _iso(t - timedelta(minutes=52)), "note": "Requested 90m lease"},
                    {"action": "approved", "actor": "lead.marcus@acme.io", "at": _iso(t - timedelta(minutes=48)), "note": "Approved CHG-1108"},
                    {"action": "revoked_early", "actor": "soc.oncall@acme.io", "at": _iso(revoked_at), "note": "Revoked early upon change rollback"},
                ],
            }
        ],
        "events": [
            _ct_event(
                event_id="evt-alex-pre-revoke",
                at=t - timedelta(minutes=35),
                principal="contractor.alex@acme.io",
                role_name="ProdDatabaseBreakGlass",
                event_source="rds.amazonaws.com",
                event_name="DescribeDBInstances",
                request_parameters={"dBInstanceIdentifier": "orders-primary"},
                token_issued_at=t - timedelta(minutes=47),
                read_only=True,
            ),
            # Replayed pre-revocation STS token 9 minutes AFTER revocation!
            _ct_event(
                event_id="evt-alex-post-revoke-replay",
                at=t - timedelta(minutes=9),
                principal="contractor.alex@acme.io",
                role_name="ProdDatabaseBreakGlass",
                event_source="rds.amazonaws.com",
                event_name="ModifyDBInstance",
                request_parameters={"dBInstanceIdentifier": "orders-primary"},
                token_issued_at=t - timedelta(minutes=47),
                source_ip="198.51.100.89",
            ),
        ],
    }


def build_audit_tampering_under_lease(anchor: datetime) -> dict[str, Any]:
    t = anchor.replace(second=0, microsecond=0)
    return {
        "leases": [
            {
                "lease_id": "HG-401",
                "principal": "admin.rogue@acme.io",
                "role_name": "ProdIAMIncidentResponder",
                "role_arn": f"arn:aws:iam::{ACCT}:role/ProdIAMIncidentResponder",
                "account_id": ACCT,
                "tier": "tier0_prod",
                "status": "active",
                "ticket_id": "INC-4950",
                "reason": "Broad emergency diagnostic lease",
                "requested_by": "admin.rogue@acme.io",
                "approved_by": "lead.marcus@acme.io",
                "duration_minutes": 60,
                "allowed_actions": ["*"],
                "allowed_resources": ["*"],
                "allowed_cidrs": ["198.51.100.0/24"],
                "require_mfa": True,
                "requested_at": t - timedelta(minutes=25),
                "starts_at": t - timedelta(minutes=20),
                "expires_at": t + timedelta(minutes=40),
                "audit_trail": [
                    {"action": "requested", "actor": "admin.rogue@acme.io", "at": _iso(t - timedelta(minutes=25)), "note": "Emergency admin lease"},
                    {"action": "approved", "actor": "lead.marcus@acme.io", "at": _iso(t - timedelta(minutes=20)), "note": "Approved"},
                ],
            }
        ],
        "events": [
            _ct_event(
                event_id="evt-rogue-stoplogging",
                at=t - timedelta(minutes=8),
                principal="admin.rogue@acme.io",
                role_name="ProdIAMIncidentResponder",
                event_source="cloudtrail.amazonaws.com",
                event_name="StopLogging",
                request_parameters={"name": "org-master-audit-trail"},
                source_ip="198.51.100.12",
            )
        ],
    }


def build_approved_maintenance_baseline(anchor: datetime) -> dict[str, Any]:
    t = anchor.replace(second=0, microsecond=0)
    return {
        "leases": [
            {
                "lease_id": "HG-501",
                "principal": "sre.priya@acme.io",
                "role_name": "ProdECSReleaseRole",
                "role_arn": f"arn:aws:iam::{ACCT}:role/ProdECSReleaseRole",
                "account_id": ACCT,
                "tier": "prod_scoped",
                "status": "active",
                "ticket_id": "CHG-1200",
                "reason": "Scheduled checkout service rolling update",
                "requested_by": "sre.priya@acme.io",
                "approved_by": "lead.marcus@acme.io",
                "duration_minutes": 60,
                "allowed_actions": ["ecs:UpdateService", "ecs:DescribeServices"],
                "allowed_resources": [f"arn:aws:ecs:us-east-1:{ACCT}:service/prod-checkout*"],
                "allowed_cidrs": ["198.51.100.0/24"],
                "require_mfa": True,
                "requested_at": t - timedelta(minutes=30),
                "starts_at": t - timedelta(minutes=25),
                "expires_at": t + timedelta(minutes=35),
                "audit_trail": [
                    {"action": "requested", "actor": "sre.priya@acme.io", "at": _iso(t - timedelta(minutes=30)), "note": "Requested 60m window"},
                    {"action": "approved", "actor": "lead.marcus@acme.io", "at": _iso(t - timedelta(minutes=25)), "note": "Approved CHG-1200"},
                ],
            }
        ],
        "events": [
            _ct_event(
                event_id="evt-clean-base-01",
                at=t - timedelta(minutes=18),
                principal="sre.priya@acme.io",
                role_name="ProdECSReleaseRole",
                event_source="ecs.amazonaws.com",
                event_name="DescribeServices",
                request_parameters={"cluster": "prod-checkout", "service": "checkout-api"},
                source_ip="198.51.100.18",
                read_only=True,
            ),
            _ct_event(
                event_id="evt-clean-base-02",
                at=t - timedelta(minutes=12),
                principal="sre.priya@acme.io",
                role_name="ProdECSReleaseRole",
                event_source="ecs.amazonaws.com",
                event_name="UpdateService",
                request_parameters={"cluster": "prod-checkout", "service": "checkout-api"},
                source_ip="198.51.100.18",
            ),
        ],
    }


SCENARIOS: dict[str, dict[str, Any]] = {
    "incident_drift_mix": {
        "name": "Active Incident & Drift Mix",
        "description": "Default live operations view combining a valid active release lease, a post-expiry lingering STS token, an in-window scope & IP escape, a zero-lease shadow admin, and 1 pending dual-control request.",
        "builder": build_incident_drift_mix,
    },
    "post_revocation_token_replay": {
        "name": "Post-Revocation Token Replay",
        "description": "Lease emergency-revoked early during a change rollback, followed by cached STS token replay 9 minutes later.",
        "builder": build_post_revocation_token_replay,
    },
    "audit_tampering_under_lease": {
        "name": "Audit Tampering Under Active Lease",
        "description": "Insider holding an active wildcard admin lease invokes cloudtrail:StopLogging (verifies HG-DET-010 anti-forensic invariant).",
        "builder": build_audit_tampering_under_lease,
    },
    "approved_maintenance_baseline": {
        "name": "Clean Maintenance Baseline",
        "description": "100% in-window, in-scope, MFA + VPN-verified operations (expected: 0 violations and 0 alerts).",
        "builder": build_approved_maintenance_baseline,
    },
}
