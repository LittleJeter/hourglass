"""Application orchestration connecting JIT lease brokering, 6-state CloudTrail reconciliation,
10 YAML temporal detection rules, ZSP posture auditing, and governance report export.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from fnmatch import fnmatchcase
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.database import (
    AccessLease,
    AuditLedgerEntry,
    CloudTrailActivity,
    RolePosture,
    RuleToggle,
    ScenarioState,
    ViolationAlert,
)
from app.detections.engine import TemporalRule, evaluate_rules_for_event, load_rules, to_sigma
from app.leases.audit_chain import append_audit_block, verify_audit_chain
from app.leases.broker import revoke_lease, serialize_lease
from app.leases.policies import (
    build_kill_switch_cli,
    build_revoke_older_sessions_policy,
    build_zsp_trust_conversion,
)
from app.leases.webhooks import build_chatops_lease_webhook, build_soar_alert_webhook
from app.reconciler.cloudtrail import (
    normalize_cloudtrail_record,
    parse_iso_utc,
    parse_raw_cloudtrail_payload,
)
from app.reconciler.evaluator import reconcile_event
from app.reconciler.scenarios import SCENARIOS, default_role_postures

SYSTEM_INVARIANTS = [
    {
        "name": "Dual-Control Separation of Duties",
        "detail": "Production and Tier-0 JIT lease requests strictly reject self-approval (approver == requester).",
    },
    {
        "name": "Missing Telemetry Never Fakes Assurance",
        "detail": "CloudTrail events lacking mfaAuthenticated or IPv4/IPv6 sourceIPAddress are graded unverified_context.",
    },
    {
        "name": "Revocation Never Auto-Closes SOC Alerts",
        "detail": "Emergency lease revocation mints AWSRevokeOlderSessions immediately while keeping triggered alerts open for human disposition.",
    },
    {
        "name": "Anti-Forensic Tampering Cannot Be Lease-Whitelisted",
        "detail": "HG-DET-010 triggers on CloudTrail/GuardDuty disabling actions even under an active wildcard admin lease.",
    },
]

UNMODELED_BOUNDARIES = [
    {
        "area": "Live AWS STS / IAM Identity Center Mutation",
        "detail": "Hourglass synthesizes exact STS SessionPolicies and AWSRevokeOlderSessions JSON locally rather than mutating a live AWS account.",
    },
    {
        "area": "Cross-Account Role Chaining",
        "detail": "Temporal reconciliation matches (principal, role_arn) within a normalized account namespace rather than multi-hop org role chains.",
    },
    {
        "area": "Hardware WebAuthn Step-Up Tokens",
        "detail": "Dual-control approval enforces distinct reviewer identities locally without an external IdP OIDC assertion exchange.",
    },
]

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
LEASE_STATUS_RANK = {"pending": 0, "active": 1, "revoked": 2, "expired": 3, "denied": 4}


def active_rules_with_state(db: Session) -> tuple[list[TemporalRule], dict[str, bool]]:
    rules = load_rules()
    toggles = {t.rule_id: t.enabled for t in db.scalars(select(RuleToggle)).all()}
    state = {r.id: toggles.get(r.id, r.enabled_by_default) for r in rules}
    return rules, state


def _remediation_cli_for_event(ev_row: CloudTrailActivity) -> str:
    cutoff = ev_row.event_time + timedelta(seconds=1)
    lid = ev_row.matched_lease_id or "SHADOW"
    pol = build_revoke_older_sessions_policy(lease_id=lid, cutoff_time=cutoff)
    rname = ev_row.role_name.replace("IAMUser:", "")
    if ev_row.role_name.startswith("IAMUser:"):
        import json

        return (
            f"aws iam put-user-policy --user-name {rname} "
            f"--policy-name HourglassRevoke-{lid} --policy-document '{json.dumps(pol, separators=(',', ':'))}'"
        )
    return build_kill_switch_cli(role_name=rname, lease_id=lid, revoke_policy=pol)


def _activity_to_dict(row: CloudTrailActivity) -> dict[str, Any]:
    et = row.event_time.replace(tzinfo=UTC) if row.event_time.tzinfo is None else row.event_time.astimezone(UTC)
    si = (
        row.session_issued_at.replace(tzinfo=UTC)
        if row.session_issued_at and row.session_issued_at.tzinfo is None
        else (row.session_issued_at.astimezone(UTC) if row.session_issued_at else None)
    )
    return {
        "event_id": row.event_id,
        "event_time": et.isoformat(),
        "principal": row.principal,
        "role_name": row.role_name,
        "role_arn": row.role_arn,
        "account_id": row.account_id,
        "action": row.action,
        "resource_arn": row.resource_arn,
        "source_ip": row.source_ip,
        "user_agent": row.user_agent,
        "mfa_authenticated": row.mfa_authenticated,
        "session_issued_at": si.isoformat() if si else None,
        "read_only": row.read_only,
        "verdict": row.verdict,
        "verdict_reason": row.verdict_reason,
        "context_assurance": row.context_assurance,
        "matched_lease_id": row.matched_lease_id,
        "delta_seconds": row.delta_seconds,
        "ingested_at": (
            row.ingested_at.replace(tzinfo=UTC)
            if row.ingested_at and row.ingested_at.tzinfo is None
            else (row.ingested_at.astimezone(UTC) if row.ingested_at else et)
        ).isoformat(),
        "delivery_lag_seconds": row.delivery_lag_seconds or 0,
        "raw_event": row.raw_event,
    }


def ingest_normalized_events(db: Session, normalized_events: list[dict[str, Any]]) -> dict[str, int]:
    """Reconcile normalized CloudTrail dicts against current leases and evaluate active YAML rules."""
    leases = list(db.scalars(select(AccessLease)).all())
    all_rules, state = active_rules_with_state(db)
    enabled_rules = [r for r in all_rules if state[r.id]]

    ingested = 0
    alerts_created = 0

    for ev in normalized_events:
        if db.get(CloudTrailActivity, ev["event_id"]) is not None:
            continue

        verdict_meta = reconcile_event(ev, leases)
        enriched = {**ev, **verdict_meta}

        row = CloudTrailActivity(
            event_id=ev["event_id"],
            event_time=ev["event_time"],
            principal=ev["principal"],
            role_name=ev["role_name"],
            role_arn=ev["role_arn"],
            account_id=ev["account_id"],
            action=ev["action"],
            resource_arn=ev["resource_arn"],
            source_ip=ev["source_ip"],
            user_agent=ev["user_agent"],
            mfa_authenticated=ev["mfa_authenticated"],
            session_issued_at=ev["session_issued_at"],
            read_only=ev["read_only"],
            verdict=verdict_meta["verdict"],
            verdict_reason=verdict_meta["verdict_reason"],
            context_assurance=verdict_meta["context_assurance"],
            matched_lease_id=verdict_meta["matched_lease_id"],
            delta_seconds=verdict_meta["delta_seconds"],
            ingested_at=ev.get("ingested_at") or datetime.now(UTC),
            delivery_lag_seconds=int(ev.get("delivery_lag_seconds") or 0),
            raw_event=ev["raw_event"],
        )
        db.add(row)
        ingested += 1

        matched_rules = evaluate_rules_for_event(enriched, enabled_rules)
        rem_cli = _remediation_cli_for_event(row)
        for rule in matched_rules:
            db.add(
                ViolationAlert(
                    event_id=row.event_id,
                    lease_id=row.matched_lease_id,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    verdict=row.verdict,
                    mitre_tactic=rule.mitre_attack.tactic,
                    mitre_technique=rule.mitre_attack.technique_id,
                    principal=row.principal,
                    role_name=row.role_name,
                    role_arn=row.role_arn,
                    action=row.action,
                    resource_arn=row.resource_arn,
                    delta_seconds=row.delta_seconds,
                    summary=row.verdict_reason,
                    remediation_cli=rem_cli,
                    status="open",
                    analyst_notes="",
                    actions_taken=[],
                    event_time=row.event_time,
                )
            )
            alerts_created += 1

    db.commit()
    return {"events_ingested": ingested, "alerts_created": alerts_created}


def ingest_raw_cloudtrail(db: Session, payload: str | dict | list) -> dict[str, int]:
    normalized = parse_raw_cloudtrail_payload(payload)
    return ingest_normalized_events(db, normalized)


def reevaluate_all_activities(db: Session) -> None:
    """Re-reconcile stored CloudTrail activities against updated leases and active rule toggles,
    preserving existing analyst dispositions/notes on matching `(event_id, rule_id)` alerts.
    """
    leases = list(db.scalars(select(AccessLease)).all())
    activities = list(db.scalars(select(CloudTrailActivity).order_by(CloudTrailActivity.event_time)).all())
    all_rules, state = active_rules_with_state(db)
    enabled_rules = [r for r in all_rules if state[r.id]]

    existing_alerts = {
        (a.event_id, a.rule_id): {
            "status": a.status,
            "analyst_notes": a.analyst_notes,
            "actions_taken": a.actions_taken,
        }
        for a in db.scalars(select(ViolationAlert)).all()
    }
    db.execute(delete(ViolationAlert))

    for act in activities:
        ev_dict = {
            "event_id": act.event_id,
            "event_time": act.event_time,
            "principal": act.principal,
            "role_name": act.role_name,
            "role_arn": act.role_arn,
            "account_id": act.account_id,
            "action": act.action,
            "resource_arn": act.resource_arn,
            "source_ip": act.source_ip,
            "mfa_authenticated": act.mfa_authenticated,
            "session_issued_at": act.session_issued_at,
            "read_only": act.read_only,
        }
        verdict_meta = reconcile_event(ev_dict, leases)
        act.verdict = verdict_meta["verdict"]
        act.verdict_reason = verdict_meta["verdict_reason"]
        act.context_assurance = verdict_meta["context_assurance"]
        act.matched_lease_id = verdict_meta["matched_lease_id"]
        act.delta_seconds = verdict_meta["delta_seconds"]

        enriched = {**ev_dict, **verdict_meta}
        rem_cli = _remediation_cli_for_event(act)
        for rule in evaluate_rules_for_event(enriched, enabled_rules):
            preserved = existing_alerts.get((act.event_id, rule.id), {})
            db.add(
                ViolationAlert(
                    event_id=act.event_id,
                    lease_id=act.matched_lease_id,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    verdict=act.verdict,
                    mitre_tactic=rule.mitre_attack.tactic,
                    mitre_technique=rule.mitre_attack.technique_id,
                    principal=act.principal,
                    role_name=act.role_name,
                    role_arn=act.role_arn,
                    action=act.action,
                    resource_arn=act.resource_arn,
                    delta_seconds=act.delta_seconds,
                    summary=act.verdict_reason,
                    remediation_cli=rem_cli,
                    status=preserved.get("status", "open"),
                    analyst_notes=preserved.get("analyst_notes", ""),
                    actions_taken=preserved.get("actions_taken", []),
                    event_time=act.event_time,
                )
            )

    db.commit()


def load_scenario(db: Session, slug: str, *, reset_rules: bool = False) -> None:
    if slug not in SCENARIOS:
        raise KeyError(f"Unknown scenario '{slug}'")

    anchor = datetime.now(UTC)
    db.execute(delete(ViolationAlert))
    db.execute(delete(CloudTrailActivity))
    db.execute(delete(AuditLedgerEntry))
    db.execute(delete(AccessLease))
    db.execute(delete(RolePosture))

    for rp in default_role_postures():
        db.add(RolePosture(**rp))

    existing_toggles = {t.rule_id: t for t in db.scalars(select(RuleToggle)).all()}
    for rule in load_rules():
        if rule.id not in existing_toggles:
            db.add(RuleToggle(rule_id=rule.id, enabled=rule.enabled_by_default))
        elif reset_rules:
            existing_toggles[rule.id].enabled = rule.enabled_by_default

    built = SCENARIOS[slug]["builder"](anchor)
    seeded_lease_objs: list[AccessLease] = []
    for ldata in built["leases"]:
        rev_pol = None
        if ldata.get("revoked_at"):
            rev_pol = build_revoke_older_sessions_policy(
                lease_id=ldata["lease_id"], cutoff_time=ldata["revoked_at"]
            )
        ls_obj = AccessLease(**ldata, revoke_policy_json=rev_pol)
        db.add(ls_obj)
        seeded_lease_objs.append(ls_obj)
    db.flush()

    # Build chronological SHA-256 hash-chained audit ledger from seeded lifecycle events
    audit_events_to_hash: list[tuple[datetime, AccessLease, dict[str, Any]]] = []
    for ls_obj in seeded_lease_objs:
        for item in ls_obj.audit_trail or []:
            parsed_dt = parse_iso_utc(item.get("at")) or anchor
            audit_events_to_hash.append((parsed_dt, ls_obj, item))
    audit_events_to_hash.sort(key=lambda x: x[0])
    for dt_val, ls_obj, item in audit_events_to_hash:
        append_audit_block(
            db,
            lease=ls_obj,
            action=str(item.get("action", "event")),
            actor=str(item.get("actor", "system")),
            note=str(item.get("note", "")),
            at=dt_val,
        )

    state_row = db.get(ScenarioState, 1)
    if state_row is None:
        db.add(ScenarioState(id=1, active_slug=slug, seeded_at=anchor))
    else:
        state_row.active_slug = slug
        state_row.seeded_at = anchor
    db.commit()

    normalized = [normalize_cloudtrail_record(r) for r in built["events"]]
    ingest_normalized_events(db, normalized)


def seed_defaults(db: Session) -> None:
    if db.get(ScenarioState, 1) is None:
        load_scenario(db, "incident_drift_mix", reset_rules=True)


def _compute_flight_recorder(
    lease_dict: dict[str, Any], activities: list[dict[str, Any]]
) -> dict[str, Any]:
    """Build chronological Flight Recorder & Granted-vs-Used Scope Right-Sizing for a single pass."""
    lid = lease_dict["lease_id"]
    linked = sorted(
        [a for a in activities if a["matched_lease_id"] == lid],
        key=lambda x: x["event_time"],
    )
    covered = [a for a in linked if a["verdict"] == "COVERED_BY_LEASE"]
    skew = [a for a in linked if a["verdict"] == "BOUNDARY_CLOCK_SKEW"]
    breaches = [
        a for a in linked if a["verdict"] not in ("COVERED_BY_LEASE", "BOUNDARY_CLOCK_SKEW")
    ]
    observed_ips = sorted({a["source_ip"] for a in linked if a.get("source_ip")})

    allowed_patterns: list[str] = lease_dict.get("allowed_actions") or []
    used_patterns: list[str] = []
    unused_patterns: list[str] = []
    for pat in allowed_patterns:
        if any(fnmatchcase(c["action"].lower(), pat.lower()) for c in [*covered, *skew]):
            used_patterns.append(pat)
        else:
            unused_patterns.append(pat)

    # Concrete invoked covered actions allow tightening wildcards (e.g. ecs:Describe* -> ecs:DescribeServices)
    concrete_used = sorted({c["action"] for c in covered})

    if lease_dict["status"] in ("pending", "denied"):
        util_state = "pending"
        recommendation = "Pass has not been activated yet."
    elif len(covered) == 0:
        util_state = "unused_pass"
        recommendation = (
            "0 in-contract API calls recorded during this lease window — confirm whether elevation was necessary."
        )
    elif unused_patterns or "*" in allowed_patterns:
        util_state = "over_scoped"
        recommendation = (
            f"Granted {len(allowed_patterns)} pattern(s), but only {len(concrete_used)} concrete action(s) "
            f"were invoked ({', '.join(concrete_used)}). Right-size future templates to drop unused grants."
        )
    else:
        util_state = "right_sized"
        recommendation = "Every granted action pattern was exercised cleanly within scope."

    return {
        "total_calls": len(linked),
        "covered_calls": len(covered),
        "clock_skew_calls": len(skew),
        "breach_calls": len(breaches),
        "observed_ips": observed_ips,
        "used_action_patterns": used_patterns,
        "unused_action_patterns": unused_patterns,
        "concrete_invoked_actions": concrete_used,
        "utilization_state": util_state,
        "right_sizing_recommendation": recommendation,
        "calls": [
            {
                "event_id": c["event_id"],
                "event_time": c["event_time"],
                "action": c["action"],
                "resource_arn": c["resource_arn"],
                "source_ip": c["source_ip"],
                "verdict": c["verdict"],
                "delta_seconds": c["delta_seconds"],
            }
            for c in linked
        ],
    }


def _build_identity_profiles(
    leases: list[dict[str, Any]],
    activities: list[dict[str, Any]],
    postures: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build per-identity Temporal Trust Profiles for co-signers & SOC reviewers."""
    principals: set[str] = set()
    for ls in leases:
        principals.add(ls["principal"])
    for act in activities:
        principals.add(act["principal"])
    for rp in postures:
        for sp in rp["standing_principals"]:
            principals.add(sp)

    profiles: list[dict[str, Any]] = []
    for pr in sorted(principals):
        p_leases = [ls for ls in leases if ls["principal"] == pr]
        p_acts = [a for a in activities if a["principal"] == pr]
        covered = sum(1 for a in p_acts if a["verdict"] == "COVERED_BY_LEASE")
        post_exp = sum(1 for a in p_acts if a["verdict"] == "POST_EXPIRY_DRIFT")
        shadow = sum(1 for a in p_acts if a["verdict"] == "UNAPPROVED_SHADOW_ADMIN")
        escapes = sum(
            1 for a in p_acts if a["verdict"] in ("SCOPE_VIOLATION", "CONTEXT_DRIFT", "PRE_ACTIVATION_CALL")
        )
        pending_retro = sum(
            1 for ls in p_leases if ls.get("retro_audit_status") == "pending_retro_audit"
        )
        standing_roles = [
            rp["role_name"] for rp in postures if pr in (rp["standing_principals"] or [])
        ]

        if shadow > 0 or standing_roles:
            posture = "shadow_bypass"
            guidance = (
                f"Holds unbrokered standing access on {', '.join(standing_roles) or 'privileged roles'}. "
                "Convert standing roles to ZSP before approving elevated passes."
            )
        elif post_exp > 0 or escapes > 0 or pending_retro > 0:
            posture = "drift_history"
            guidance = (
                "Prior session exhibited post-expiry token spillover, scope/IP drift, or awaits SEV-1 retro-audit. "
                "Pin strict resource ARNs, VPN CIDR, and short 15–30m TTLs when co-signing."
            )
        else:
            posture = "clean_track_record"
            guidance = "100% of recorded calls stayed inside approved lease windows, ARNs, and VPN CIDRs."

        profiles.append(
            {
                "principal": pr,
                "trust_posture": posture,
                "total_leases": len(p_leases),
                "active_leases": sum(1 for ls in p_leases if ls["status"] == "active"),
                "covered_calls": covered,
                "post_expiry_calls": post_exp,
                "scope_or_ip_escapes": escapes,
                "shadow_calls": shadow,
                "pending_retro_audits": pending_retro,
                "standing_bypass_roles": standing_roles,
                "cosigner_guidance": guidance,
                "lease_ids": [ls["lease_id"] for ls in p_leases],
            }
        )

    rank = {"shadow_bypass": 0, "drift_history": 1, "clean_track_record": 2}
    profiles.sort(key=lambda x: (rank.get(x["trust_posture"], 9), x["principal"]))
    return profiles


def convert_role_to_zsp(db: Session, role_name: str) -> dict[str, Any]:
    rp = db.scalar(select(RolePosture).where(RolePosture.role_name == role_name))
    if not rp:
        raise KeyError(f"Role '{role_name}' not found in ZSP inventory")
    removed = list(rp.standing_principals or [])
    rp.access_model = "jit_enforced"
    rp.standing_principals = []
    rp.recommended_fix = (
        f"Converted to ZSP — detached standing trust ({', '.join(removed) or 'legacy'}) "
        "and enforced HourglassJITBrokerRole SessionPolicy condition."
    )
    db.commit()
    return build_dashboard(db)


def get_lease_webhook_preview(db: Session, lease_id: str) -> dict[str, Any]:
    ls = db.get(AccessLease, lease_id)
    if not ls:
        raise KeyError(f"Lease '{lease_id}' not found")
    return build_chatops_lease_webhook(serialize_lease(ls))


def get_alert_webhook_preview(db: Session, alert_id: int) -> dict[str, Any]:
    dash = build_dashboard(db)
    found = next((a for a in dash["alerts"] if a["id"] == alert_id), None)
    if not found:
        raise KeyError(f"Alert '{alert_id}' not found")
    return build_soar_alert_webhook(found)


def build_dashboard(db: Session) -> dict[str, Any]:
    now = datetime.now(UTC)
    state_row = db.get(ScenarioState, 1)
    active_slug = state_row.active_slug if state_row else "incident_drift_mix"

    lease_rows = list(db.scalars(select(AccessLease)).all())
    serialized_leases = [serialize_lease(ls, now) for ls in lease_rows]
    serialized_leases.sort(
        key=lambda x: (LEASE_STATUS_RANK.get(x["status"], 9), x["principal"])
    )

    act_rows = list(
        db.scalars(select(CloudTrailActivity).order_by(CloudTrailActivity.event_time.desc())).all()
    )
    activities = [_activity_to_dict(a) for a in act_rows]
    by_event_id = {a["event_id"]: a for a in activities}

    for ls_dict in serialized_leases:
        ls_dict["flight_recorder"] = _compute_flight_recorder(ls_dict, activities)

    alert_rows = list(
        db.scalars(select(ViolationAlert).order_by(ViolationAlert.event_time.desc())).all()
    )
    alerts = [
        {
            "id": al.id,
            "event_id": al.event_id,
            "lease_id": al.lease_id,
            "rule_id": al.rule_id,
            "rule_name": al.rule_name,
            "severity": al.severity,
            "verdict": al.verdict,
            "mitre_tactic": al.mitre_tactic,
            "mitre_technique": al.mitre_technique,
            "principal": al.principal,
            "role_name": al.role_name,
            "role_arn": al.role_arn,
            "action": al.action,
            "resource_arn": al.resource_arn,
            "delta_seconds": al.delta_seconds,
            "summary": al.summary,
            "remediation_cli": al.remediation_cli,
            "status": al.status,
            "analyst_notes": al.analyst_notes,
            "actions_taken": al.actions_taken or [],
            "event_time": (
                al.event_time.replace(tzinfo=UTC)
                if al.event_time.tzinfo is None
                else al.event_time.astimezone(UTC)
            ).isoformat(),
            "event_detail": by_event_id.get(al.event_id),
        }
        for al in alert_rows
    ]
    alerts.sort(key=lambda a: (a["status"] == "resolved", SEVERITY_RANK.get(a["severity"], 9), a["id"]))

    postures = [
        {
            "role_arn": rp.role_arn,
            "role_name": rp.role_name,
            "account_id": rp.account_id,
            "tier": rp.tier,
            "access_model": rp.access_model,
            "standing_principals": rp.standing_principals or [],
            "max_lease_minutes": rp.max_lease_minutes,
            "requires_dual_control": rp.requires_dual_control,
            "recommended_fix": rp.recommended_fix,
            "zsp_conversion": (
                build_zsp_trust_conversion(
                    account_id=rp.account_id,
                    role_name=rp.role_name,
                    standing_principals=rp.standing_principals or [],
                    max_lease_minutes=rp.max_lease_minutes,
                )
                if rp.access_model == "standing_bypass_risk"
                else None
            ),
        }
        for rp in db.scalars(select(RolePosture).order_by(RolePosture.access_model.desc(), RolePosture.role_name)).all()
    ]
    identity_profiles = _build_identity_profiles(serialized_leases, activities, postures)

    all_rules, rule_state = active_rules_with_state(db)

    # Compute Calendar Swimlane window (`[now - 105m, now + 55m]`, expanded if events/leases fall wider)
    win_start = now - timedelta(minutes=100)
    win_end = now + timedelta(minutes=50)
    for ls in lease_rows:
        if ls.starts_at:
            st = ls.starts_at.replace(tzinfo=UTC) if ls.starts_at.tzinfo is None else ls.starts_at
            win_start = min(win_start, st - timedelta(minutes=8))
        if ls.expires_at:
            ex = ls.expires_at.replace(tzinfo=UTC) if ls.expires_at.tzinfo is None else ls.expires_at
            win_end = max(win_end, ex + timedelta(minutes=8))
    for ar in act_rows:
        et = ar.event_time.replace(tzinfo=UTC) if ar.event_time.tzinfo is None else ar.event_time
        win_start = min(win_start, et - timedelta(minutes=8))
        win_end = max(win_end, et + timedelta(minutes=8))

    # Group swimlane tracks by `(principal, role_name)`
    track_keys: list[tuple[str, str]] = []
    seen_tk: set[tuple[str, str]] = set()
    for ls in serialized_leases:
        tk = (ls["principal"], ls["role_name"])
        if tk not in seen_tk:
            seen_tk.add(tk)
            track_keys.append(tk)
    for act in activities:
        tk = (act["principal"], act["role_name"])
        if tk not in seen_tk:
            seen_tk.add(tk)
            track_keys.append(tk)

    tracks = []
    for principal, rname in track_keys:
        t_leases = [
            ls for ls in serialized_leases if ls["principal"] == principal and ls["role_name"] == rname
        ]
        t_events = [
            act for act in activities if act["principal"] == principal and act["role_name"] == rname
        ]
        has_breach = any(
            e["verdict"] not in ("COVERED_BY_LEASE", "BOUNDARY_CLOCK_SKEW") for e in t_events
        )
        tracks.append(
            {
                "track_id": f"{principal}::{rname}",
                "principal": principal,
                "role_name": rname,
                "has_violation": has_breach,
                "leases": t_leases,
                "events": sorted(t_events, key=lambda e: e["event_time"]),
            }
        )

    open_alerts = [a for a in alerts if a["status"] != "resolved"]

    return {
        "now": now.isoformat(),
        "scenario": {
            "active_slug": active_slug,
            "name": SCENARIOS.get(active_slug, {}).get("name", active_slug),
            "description": SCENARIOS.get(active_slug, {}).get("description", ""),
            "available": [
                {
                    "slug": s,
                    "name": m["name"],
                    "description": m["description"],
                    "is_active": s == active_slug,
                }
                for s, m in SCENARIOS.items()
            ],
        },
        "kpis": {
            "active_leases": sum(1 for ls in serialized_leases if ls["status"] == "active"),
            "pending_requests": sum(1 for ls in serialized_leases if ls["status"] == "pending"),
            "expired_or_revoked": sum(
                1 for ls in serialized_leases if ls["status"] in ("expired", "revoked")
            ),
            "open_violations": len(open_alerts),
            "post_expiry_calls": sum(1 for a in activities if a["verdict"] == "POST_EXPIRY_DRIFT"),
            "shadow_admin_calls": sum(
                1 for a in activities if a["verdict"] == "UNAPPROVED_SHADOW_ADMIN"
            ),
            "scope_or_context_escapes": sum(
                1 for a in activities if a["verdict"] in ("SCOPE_VIOLATION", "CONTEXT_DRIFT")
            ),
            "covered_calls": sum(1 for a in activities if a["verdict"] == "COVERED_BY_LEASE"),
            "clock_skew_calls": sum(
                1 for a in activities if a["verdict"] == "BOUNDARY_CLOCK_SKEW"
            ),
            "zsp_enforced_roles": sum(1 for r in postures if r["access_model"] == "jit_enforced"),
            "standing_bypass_roles": sum(
                1 for r in postures if r["access_model"] == "standing_bypass_risk"
            ),
            "active_rules": sum(1 for v in rule_state.values() if v),
            "total_rules": len(all_rules),
            "pending_retro_audits": sum(
                1 for ls in serialized_leases if ls.get("retro_audit_status") == "pending_retro_audit"
            ),
            "over_scoped_passes": sum(
                1
                for ls in serialized_leases
                if (ls.get("flight_recorder") or {}).get("utilization_state")
                in ("over_scoped", "unused_pass")
            ),
        },
        "swimlane": {
            "window_start": win_start.isoformat(),
            "window_end": win_end.isoformat(),
            "now": now.isoformat(),
            "tracks": tracks,
        },
        "leases": serialized_leases,
        "alerts": alerts,
        "activities": activities,
        "role_postures": postures,
        "identities": identity_profiles,
        "audit_chain": verify_audit_chain(db),
        "invariants": SYSTEM_INVARIANTS,
        "unmodeled_boundaries": UNMODELED_BOUNDARIES,
    }


def list_rules_payload(db: Session) -> list[dict[str, Any]]:
    all_rules, state = active_rules_with_state(db)
    alert_counts: dict[str, int] = {}
    for al in db.scalars(select(ViolationAlert)).all():
        alert_counts[al.rule_id] = alert_counts.get(al.rule_id, 0) + 1

    return [
        {
            "id": r.id,
            "name": r.name,
            "description": r.description,
            "severity": r.severity,
            "enabled": state[r.id],
            "enabled_by_default": r.enabled_by_default,
            "mitre_attack": r.mitre_attack.model_dump(),
            "match": r.match.model_dump(),
            "rationale": r.rationale,
            "false_positives": r.false_positives,
            "response_steps": r.response_steps,
            "raw_yaml": r.raw_yaml,
            "sigma_yaml": to_sigma(r),
            "triggered_count": alert_counts.get(r.id, 0),
        }
        for r in all_rules
    ]


def update_alert_triage(
    db: Session,
    *,
    alert_id: int,
    status: str | None = None,
    analyst_notes: str | None = None,
    execute_kill_switch: bool = False,
    actor: str = "soc.oncall@acme.io",
) -> dict[str, Any]:
    alert = db.get(ViolationAlert, alert_id)
    if not alert:
        raise KeyError(f"Alert '{alert_id}' not found")

    valid_statuses = {"open", "investigating", "resolved"}
    if status is not None:
        if status not in valid_statuses:
            raise ValueError(f"Invalid alert status '{status}'")
        alert.status = status

    if analyst_notes is not None:
        alert.analyst_notes = analyst_notes

    if execute_kill_switch:
        now_iso = datetime.now(UTC).isoformat()
        actions = list(alert.actions_taken or [])
        actions.append(
            {
                "action": "mint_aws_revoke_older_sessions",
                "actor": actor,
                "at": now_iso,
                "detail": f"Generated AWSRevokeOlderSessions inline Deny policy on {alert.role_name}",
            }
        )
        # If linked lease is still active/expired (not yet revoked), emergency-revoke it too
        # Invariant: alert.status is NEVER auto-set to 'resolved' by containment!
        if alert.lease_id:
            ls = db.get(AccessLease, alert.lease_id)
            if ls and ls.status not in ("revoked", "denied"):
                revoke_lease(
                    db,
                    lease_id=ls.lease_id,
                    actor=actor,
                    reason=f"Triggered from violation alert #{alert.id} ({alert.rule_id})",
                )
                actions.append(
                    {
                        "action": "emergency_revoke_lease",
                        "actor": actor,
                        "at": now_iso,
                        "detail": f"Revoked lease {ls.lease_id}",
                    }
                )
        alert.actions_taken = actions

    db.commit()
    return build_dashboard(db)


def build_governance_report(db: Session) -> dict[str, Any]:
    dash = build_dashboard(db)
    kpis = dash["kpis"]
    scen = dash["scenario"]
    gen_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        f"# Hourglass JIT Privilege & Temporal SOC Audit Report — {scen['name']}",
        "",
        f"- **Generated:** {gen_at}",
        f"- **Active Leases:** {kpis['active_leases']} active · {kpis['pending_requests']} pending · {kpis['expired_or_revoked']} expired/revoked",
        f"- **Privileged API Calls Audited:** {len(dash['activities'])} "
        f"({kpis['covered_calls']} covered by lease, {kpis['post_expiry_calls']} post-expiry drift, "
        f"{kpis['scope_or_context_escapes']} scope/context escapes, {kpis['shadow_admin_calls']} zero-lease shadow admin)",
        f"- **Open SOC Violation Alerts:** {kpis['open_violations']}",
        f"- **Zero-Standing-Privilege Roles:** {kpis['zsp_enforced_roles']} JIT-enforced · {kpis['standing_bypass_roles']} carrying standing bypass risk",
        "",
        "---",
        "",
        "## 1. Triggered Temporal & Out-of-Window Violations",
        "",
    ]

    if not dash["alerts"]:
        lines.append("Zero out-of-window, scope-escape, or shadow-admin violations detected.")
        lines.append("")
    else:
        for al in dash["alerts"]:
            lines.append(
                f"### [{al['severity'].upper()} · {al['status'].upper()}] {al['rule_id']} — {al['rule_name']}"
            )
            lines.append(
                f"- **Actor / Role:** `{al['principal']}` via `{al['role_name']}` · **Action:** `{al['action']}` on `{al['resource_arn']}`"
            )
            lines.append(f"- **Temporal Verdict:** `{al['verdict']}` — {al['summary']}")
            lines.append(f"- **Kill-Switch CLI:** `{al['remediation_cli']}`")
            if al["analyst_notes"]:
                lines.append(f"- **Analyst Notes:** {al['analyst_notes']}")
            lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## 2. JIT Elevation Lease Ledger",
            "",
            "| Lease | Ticket | Principal | Role | Status | Approved By | TTL |",
            "|---|---|---|---|---|---|---:|",
        ]
    )
    for ls in dash["leases"]:
        lines.append(
            f"| `{ls['lease_id']}` | `{ls['ticket_id']}` | `{ls['principal']}` | `{ls['role_name']}` | "
            f"**{ls['status']}** | {ls['approved_by'] or '—'} | {ls['duration_minutes']}m |"
        )
    lines.append("")

    lines.extend(["---", "", "## 3. Zero-Standing-Privilege (ZSP) Role Readiness", ""])
    for rp in dash["role_postures"]:
        lines.append(
            f"- **`{rp['role_name']}`** (`{rp['access_model']}`): {rp['recommended_fix']}"
        )

    lines.extend(["", "---", "", "## 4. Unmodeled Boundaries", ""])
    for b in dash["unmodeled_boundaries"]:
        lines.append(f"- **{b['area']}:** {b['detail']}")

    return {
        "filename_base": f"hourglass-jit-audit-{scen['active_slug']}",
        "generated_at": gen_at,
        "markdown": "\n".join(lines) + "\n",
        "json_report": {
            "generated_at": gen_at,
            "scenario": scen["active_slug"],
            "kpis": kpis,
            "alerts": dash["alerts"],
            "leases": dash["leases"],
            "role_postures": dash["role_postures"],
            "unmodeled_boundaries": dash["unmodeled_boundaries"],
        },
    }
