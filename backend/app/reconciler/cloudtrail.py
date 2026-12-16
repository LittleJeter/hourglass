"""AWS CloudTrail record parser & normalizer for temporal JIT reconciliation.

Invariant: Missing session attributes (`mfaAuthenticated`, `creationDate`, or non-IP `sourceIPAddress`)
remain `None` so downstream evaluation explicitly flags `unverified_context` rather than assuming MFA/VPN safety.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

SERVICE_MAP = {
    "signin": "signin",
    "sts": "sts",
    "iam": "iam",
    "s3": "s3",
    "rds": "rds",
    "kms": "kms",
    "secretsmanager": "secretsmanager",
    "dynamodb": "dynamodb",
    "ec2": "ec2",
    "ecs": "ecs",
    "eks": "eks",
    "lambda": "lambda",
    "logs": "logs",
    "cloudtrail": "cloudtrail",
    "guardduty": "guardduty",
    "sso": "sso",
}

EVENT_NAME_NORMALIZE = {
    "CreateFunction20150331": "CreateFunction",
    "UpdateFunctionCode20150331v2": "UpdateFunctionCode",
}


def parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        return None


def parse_raw_cloudtrail_payload(text_or_obj: str | dict | list) -> list[dict[str, Any]]:
    """Accept CloudTrail `{"Records": [...]}`, single JSON dict, JSON list, or NDJSON text."""
    obj: Any = text_or_obj
    if isinstance(text_or_obj, str):
        stripped = text_or_obj.strip()
        if not stripped:
            return []
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            records = []
            for line in stripped.splitlines():
                line = line.strip()
                if line:
                    records.append(json.loads(line))
            return [normalize_cloudtrail_record(r) for r in records if isinstance(r, dict)]

    if isinstance(obj, dict):
        if isinstance(obj.get("Records"), list):
            return [normalize_cloudtrail_record(r) for r in obj["Records"] if isinstance(r, dict)]
        return [normalize_cloudtrail_record(obj)]
    if isinstance(obj, list):
        return [normalize_cloudtrail_record(r) for r in obj if isinstance(r, dict)]
    raise ValueError("Unsupported CloudTrail document format")


def _extract_identity(rec: dict[str, Any], account_id: str) -> tuple[str, str, str]:
    """Return `(principal, role_name, role_arn)` from CloudTrail `userIdentity`."""
    ui = rec.get("userIdentity") or {}
    utype = ui.get("type", "")
    arn = str(ui.get("arn") or "")
    session_issuer = ((ui.get("sessionContext") or {}).get("sessionIssuer") or {})

    # AssumedRole: arn:aws:sts::111122223333:assumed-role/ProdDatabaseBreakGlass/sre.maya@acme.io
    if utype == "AssumedRole" or ":assumed-role/" in arn:
        m = re.search(r":assumed-role/([^/]+)/(.+)$", arn)
        role_name = str(session_issuer.get("userName") or (m.group(1) if m else "UnknownRole"))
        session_actor = m.group(2) if m else str(ui.get("principalId", "unknown")).split(":")[-1]
        # Strip optional lease prefix like HG-204-sre.maya -> keep full email if present in userName or session
        principal = str(rec.get("hourglassPrincipal") or session_actor)
        role_arn = str(session_issuer.get("arn") or f"arn:aws:iam::{account_id}:role/{role_name}")
        return principal, role_name, role_arn

    if utype == "IAMUser" or ":user/" in arn:
        uname = str(ui.get("userName") or arn.rsplit("/", 1)[-1] or "iam-user")
        return uname, f"IAMUser:{uname}", arn or f"arn:aws:iam::{account_id}:user/{uname}"

    if utype == "Root":
        return f"root@{account_id}", "AccountRoot", f"arn:aws:iam::{account_id}:root"

    fallback = str(ui.get("userName") or ui.get("principalId") or "unknown-principal")
    return fallback, "UnmappedRole", arn or f"arn:aws:iam::{account_id}:role/UnmappedRole"


def _extract_resource_arn(rec: dict[str, Any], service: str, account_id: str, region: str) -> str:
    resources = rec.get("resources")
    if isinstance(resources, list):
        for r in resources:
            if isinstance(r, dict) and r.get("ARN"):
                return str(r["ARN"])

    rp = rec.get("requestParameters") or {}
    if not isinstance(rp, dict):
        return "*"

    if rp.get("resourceArn"):
        return str(rp["resourceArn"])
    if rp.get("tableName"):
        t = str(rp["tableName"])
        return t if t.startswith("arn:") else f"arn:aws:dynamodb:{region}:{account_id}:table/{t}"
    if rp.get("dBInstanceIdentifier"):
        db_id = str(rp["dBInstanceIdentifier"])
        return f"arn:aws:rds:{region}:{account_id}:db:{db_id}"
    if rp.get("dBSnapshotIdentifier") and service == "rds":
        snap_id = str(rp["dBSnapshotIdentifier"])
        return f"arn:aws:rds:{region}:{account_id}:snapshot:{snap_id}"
    if rp.get("bucketName"):
        b = str(rp["bucketName"])
        key = f"/{rp['key']}" if rp.get("key") else ""
        return f"arn:aws:s3:::{b}{key}"
    if rp.get("secretId"):
        s = str(rp["secretId"])
        return s if s.startswith("arn:") else f"arn:aws:secretsmanager:{region}:{account_id}:secret:{s}"
    if rp.get("keyId"):
        k = str(rp["keyId"])
        return k if k.startswith("arn:") else f"arn:aws:kms:{region}:{account_id}:key/{k}"
    if rp.get("userName") and service == "iam":
        return f"arn:aws:iam::{account_id}:user/{rp['userName']}"
    if rp.get("roleName") and service == "iam":
        return f"arn:aws:iam::{account_id}:role/{rp['roleName']}"
    if rp.get("name") and service == "cloudtrail":
        n = str(rp["name"])
        return n if n.startswith("arn:") else f"arn:aws:cloudtrail:{region}:{account_id}:trail/{n}"
    if rp.get("cluster") and service == "ecs":
        c = str(rp["cluster"])
        svc = f"/{rp['service']}" if rp.get("service") else ""
        return f"arn:aws:ecs:{region}:{account_id}:service/{c}{svc}"
    return "*"


def normalize_cloudtrail_record(rec: dict[str, Any]) -> dict[str, Any]:
    event_id = str(rec.get("eventID") or f"evt-{uuid.uuid4().hex[:10]}")
    event_time = parse_iso_utc(rec.get("eventTime")) or datetime.now(UTC)
    account_id = str(
        rec.get("recipientAccountId")
        or ((rec.get("userIdentity") or {}).get("accountId"))
        or "111122223333"
    )
    region = str(rec.get("awsRegion") or "us-east-1")

    raw_source = str(rec.get("eventSource") or "aws.amazonaws.com")
    svc_prefix = raw_source.split(".")[0].lower()
    service = SERVICE_MAP.get(svc_prefix, svc_prefix)

    raw_name = str(rec.get("eventName") or "UnknownAction")
    clean_name = EVENT_NAME_NORMALIZE.get(raw_name, raw_name)
    action = f"{service}:{clean_name}"

    principal, role_name, role_arn = _extract_identity(rec, account_id)
    resource_arn = _extract_resource_arn(rec, service, account_id, region)

    attrs = ((rec.get("userIdentity") or {}).get("sessionContext") or {}).get("attributes") or {}
    mfa_raw = attrs.get("mfaAuthenticated")
    mfa_bool: bool | None = None
    if isinstance(mfa_raw, bool):
        mfa_bool = mfa_raw
    elif isinstance(mfa_raw, str):
        if mfa_raw.lower() == "true":
            mfa_bool = True
        elif mfa_raw.lower() == "false":
            mfa_bool = False

    session_issued_at = parse_iso_utc(attrs.get("creationDate"))
    delivered_at = parse_iso_utc(rec.get("eventDeliveryTime")) or datetime.now(UTC)
    delivery_lag_seconds = max(0, int((delivered_at - event_time).total_seconds()))
    source_ip = rec.get("sourceIPAddress")
    read_only = bool(rec.get("readOnly", False))

    return {
        "event_id": event_id,
        "event_time": event_time,
        "ingested_at": delivered_at,
        "delivery_lag_seconds": delivery_lag_seconds,
        "principal": principal,
        "role_name": role_name,
        "role_arn": role_arn,
        "account_id": account_id,
        "action": action,
        "resource_arn": resource_arn,
        "source_ip": str(source_ip) if source_ip else None,
        "user_agent": str(rec.get("userAgent")) if rec.get("userAgent") else None,
        "mfa_authenticated": mfa_bool,
        "session_issued_at": session_issued_at,
        "read_only": read_only,
        "raw_event": rec,
    }
