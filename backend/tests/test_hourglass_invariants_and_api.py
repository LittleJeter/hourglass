import json
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from app.database import AuditLedgerEntry, get_db
from app.leases.webhooks import verify_webhook_signature
from app.main import app


def test_incident_drift_mix_verdicts_and_kpis(client: TestClient):
    dash = client.get("/api/v1/dashboard").json()
    kpis = dash["kpis"]
    assert dash["scenario"]["active_slug"] == "incident_drift_mix"
    assert kpis["active_leases"] == 2
    assert kpis["pending_requests"] == 1
    assert kpis["expired_or_revoked"] == 1
    assert kpis["post_expiry_calls"] == 1
    assert kpis["shadow_admin_calls"] == 2
    assert kpis["scope_or_context_escapes"] == 2
    assert kpis["covered_calls"] == 3
    assert kpis["open_violations"] >= 6

    # Missing MFA telemetry on dev.jordan@acme.io is explicitly graded unverified_context (never assumed verified!)
    jordan_events = [a for a in dash["activities"] if a["principal"] == "dev.jordan@acme.io"]
    assert len(jordan_events) == 2
    assert all(e["context_assurance"] == "unverified_context" for e in jordan_events)
    assert all(e["verdict"] == "UNAPPROVED_SHADOW_ADMIN" for e in jordan_events)


def test_dual_control_self_approval_rejected_and_peer_approval_succeeds(client: TestClient):
    # Pending lease HG-209 was requested by sec.elena@acme.io on Tier-0 ProdIAMIncidentResponder
    self_resp = client.post(
        "/api/v1/leases/HG-209/approve",
        json={"approver": "sec.elena@acme.io"},
    )
    assert self_resp.status_code == 400
    assert "Dual-control violation" in self_resp.json()["detail"]

    # Peer approval by lead.marcus@acme.io succeeds and synthesizes STS Session Policy JSON
    peer_resp = client.post(
        "/api/v1/leases/HG-209/approve",
        json={"approver": "lead.marcus@acme.io"},
    )
    assert peer_resp.status_code == 200
    dash = peer_resp.json()
    hg_209 = next(ls for ls in dash["leases"] if ls["lease_id"] == "HG-209")
    assert hg_209["status"] == "active"
    assert hg_209["approved_by"] == "lead.marcus@acme.io"
    assert hg_209["session_policy_json"]["Statement"][0]["Condition"]["DateLessThan"]["aws:CurrentTime"]
    assert "--policy" in hg_209["assume_role_cli"]


def test_revocation_mints_revoke_older_sessions_without_auto_closing_alerts(client: TestClient):
    dash_before = client.get("/api/v1/dashboard").json()
    carlos_alerts_before = [
        a for a in dash_before["alerts"] if a["lease_id"] == "HG-207" and a["status"] == "open"
    ]
    assert len(carlos_alerts_before) >= 2

    # Emergency-revoke HG-207
    rev = client.post(
        "/api/v1/leases/HG-207/revoke",
        json={"actor": "soc.oncall@acme.io", "reason": "Scope escape & external IP detected"},
    )
    assert rev.status_code == 200
    dash_after = rev.json()

    hg_207 = next(ls for ls in dash_after["leases"] if ls["lease_id"] == "HG-207")
    assert hg_207["status"] == "revoked"
    stmt = hg_207["revoke_policy_json"]["Statement"][0]
    assert stmt["Effect"] == "Deny"
    assert "aws:TokenIssueTime" in stmt["Condition"]["DateLessThan"]

    # Invariant: Revoking the lease MUST NOT auto-resolve open violation alerts!
    carlos_alerts_after = [
        a for a in dash_after["alerts"] if a["lease_id"] == "HG-207" and a["status"] == "open"
    ]
    assert len(carlos_alerts_after) >= 2

    # Analyst explicitly dispositions one alert to 'investigating' with kill-switch log
    target_id = carlos_alerts_after[0]["id"]
    triaged = client.patch(
        f"/api/v1/alerts/{target_id}",
        json={"status": "investigating", "analyst_notes": "Escalated to Carlos's manager", "execute_kill_switch": True},
    ).json()
    updated_al = next(a for a in triaged["alerts"] if a["id"] == target_id)
    assert updated_al["status"] == "investigating"
    assert len(updated_al["actions_taken"]) >= 1


def test_post_revocation_replay_anti_forensic_invariant_and_clean_baseline(client: TestClient):
    # Scenario 2: Post-revocation STS token replay
    s2 = client.post("/api/v1/scenarios/post_revocation_token_replay/activate").json()
    replay_ev = next(a for a in s2["activities"] if a["event_id"] == "evt-alex-post-revoke-replay")
    assert replay_ev["verdict"] == "POST_EXPIRY_DRIFT"
    assert "cached STS token minted prior to revocation" in replay_ev["verdict_reason"]

    # Scenario 3: Audit trail tampering under active wildcard lease still triggers HG-DET-010!
    s3 = client.post("/api/v1/scenarios/audit_tampering_under_lease/activate").json()
    stop_ev = s3["activities"][0]
    assert stop_ev["verdict"] == "COVERED_BY_LEASE"
    assert any(al["rule_id"] == "HG-DET-010" for al in s3["alerts"])

    # Scenario 4: Clean maintenance baseline produces 0 violations and 0 alerts!
    s4 = client.post("/api/v1/scenarios/approved_maintenance_baseline/activate").json()
    assert s4["kpis"]["open_violations"] == 0
    assert s4["alerts"] == []
    assert all(a["verdict"] == "COVERED_BY_LEASE" for a in s4["activities"])


def test_custom_lease_creation_pre_window_call_and_report_export(client: TestClient):
    # Create a new lease request and test custom CloudTrail ingestion + report export
    create_resp = client.post(
        "/api/v1/leases",
        json={
            "principal": "sre.noah@acme.io",
            "role_name": "ProdECSReleaseRole",
            "tier": "prod_scoped",
            "ticket_id": "CHG-1310",
            "reason": "Deploy canary",
            "duration_minutes": 30,
            "allowed_actions": ["ecs:UpdateService"],
            "allowed_resources": ["*"],
            "allowed_cidrs": ["198.51.100.0/24"],
            "require_mfa": True,
        },
    )
    assert create_resp.status_code == 200
    new_lease = next(
        ls for ls in create_resp.json()["leases"] if ls["principal"] == "sre.noah@acme.io"
    )
    lid = new_lease["lease_id"]

    # Approve via peer, then ingest a CloudTrail call occurring 10m BEFORE starts_at -> PRE_ACTIVATION_CALL!
    client.post(f"/api/v1/leases/{lid}/approve", json={"approver": "lead.marcus@acme.io"})
    pre_time = (datetime.now(UTC) - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ing = client.post(
        "/api/v1/events/ingest",
        json={
            "payload": {
                "Records": [
                    {
                        "eventID": "evt-noah-prewin-01",
                        "eventTime": pre_time,
                        "eventSource": "ecs.amazonaws.com",
                        "eventName": "UpdateService",
                        "awsRegion": "us-east-1",
                        "sourceIPAddress": "198.51.100.19",
                        "recipientAccountId": "111122223333",
                        "userIdentity": {
                            "type": "AssumedRole",
                            "accountId": "111122223333",
                            "arn": "arn:aws:sts::111122223333:assumed-role/ProdECSReleaseRole/sre.noah@acme.io",
                            "sessionContext": {
                                "attributes": {"mfaAuthenticated": "true"},
                                "sessionIssuer": {
                                    "userName": "ProdECSReleaseRole",
                                    "arn": "arn:aws:iam::111122223333:role/ProdECSReleaseRole",
                                },
                            },
                        },
                    }
                ]
            }
        },
    )
    assert ing.status_code == 200
    noah_act = next(
        a for a in ing.json()["dashboard"]["activities"] if a["event_id"] == "evt-noah-prewin-01"
    )
    assert noah_act["verdict"] == "PRE_ACTIVATION_CALL"
    assert any(al["rule_id"] == "HG-DET-007" for al in ing.json()["dashboard"]["alerts"])

    # Export governance report
    rep = client.get("/api/v1/export/report").json()
    assert "# Hourglass JIT Privilege & Temporal SOC Audit Report" in rep["markdown"]
    assert "leases" in rep["json_report"]


def test_flight_recorder_break_glass_retro_audit_zsp_conversion_and_extensions(client: TestClient):
    dash = client.get("/api/v1/dashboard").json()

    # 1. Flight Recorder & Scope Right-Sizing on HG-204 (sre.maya@acme.io)
    hg_204 = next(ls for ls in dash["leases"] if ls["lease_id"] == "HG-204")
    fr = hg_204["flight_recorder"]
    assert fr["total_calls"] == 3
    assert fr["covered_calls"] == 1
    assert fr["clock_skew_calls"] == 1
    assert fr["breach_calls"] == 1
    assert "rds:ModifyDBInstance" in fr["used_action_patterns"]
    assert "rds:RebootDBInstance" in fr["unused_action_patterns"]
    assert fr["utilization_state"] == "over_scoped"
    assert hg_204["is_break_glass"] is True
    assert hg_204["retro_audit_status"] == "pending_retro_audit"

    # Self-retro-audit by requester sre.maya@acme.io is strictly rejected!
    self_retro = client.post(
        "/api/v1/leases/HG-204/retro-audit",
        json={"reviewer": "sre.maya@acme.io", "notes": "LGTM"},
    )
    assert self_retro.status_code == 400
    assert "Dual-control violation" in self_retro.json()["detail"]

    # Peer retro-audit by lead.marcus@acme.io succeeds
    peer_retro = client.post(
        "/api/v1/leases/HG-204/retro-audit",
        json={"reviewer": "lead.marcus@acme.io", "notes": "Reviewed RDS parameter change; flagged post-expiry snapshot"},
    )
    assert peer_retro.status_code == 200
    hg_204_after = next(ls for ls in peer_retro.json()["leases"] if ls["lease_id"] == "HG-204")
    assert hg_204_after["retro_audit_status"] == "retro_verified"

    # 2. SEV-1 Emergency Break-Glass issuance: >15m rejected, <=15m activates immediately with anti-tamper Deny!
    too_long_bg = client.post(
        "/api/v1/leases",
        json={
            "principal": "sre.priya@acme.io",
            "role_name": "ProdDatabaseBreakGlass",
            "tier": "tier0_prod",
            "ticket_id": "INC-5001",
            "reason": "SEV-1 DB failover",
            "duration_minutes": 60,
            "allowed_actions": ["rds:*"],
            "allowed_resources": ["*"],
            "is_break_glass": True,
        },
    )
    assert too_long_bg.status_code == 400

    valid_bg = client.post(
        "/api/v1/leases",
        json={
            "principal": "sre.priya@acme.io",
            "role_name": "ProdDatabaseBreakGlass",
            "tier": "tier0_prod",
            "ticket_id": "INC-5001",
            "reason": "SEV-1 DB failover",
            "duration_minutes": 15,
            "allowed_actions": ["rds:RebootDBInstance"],
            "allowed_resources": ["*"],
            "is_break_glass": True,
        },
    )
    assert valid_bg.status_code == 200
    bg_pass = next(
        ls for ls in valid_bg.json()["leases"] if ls["ticket_id"] == "INC-5001"
    )
    assert bg_pass["status"] == "active"
    assert bg_pass["retro_audit_status"] == "pending_retro_audit"
    deny_stmt = bg_pass["session_policy_json"]["Statement"][1]
    assert deny_stmt["Effect"] == "Deny"
    assert "cloudtrail:StopLogging" in deny_stmt["Action"]

    # 3. Dual-Control +15m Lease Extension on HG-208 (sre.priya@acme.io)
    self_ext = client.post(
        "/api/v1/leases/HG-208/extend",
        json={"approver": "sre.priya@acme.io", "extend_minutes": 15},
    )
    assert self_ext.status_code == 400

    peer_ext = client.post(
        "/api/v1/leases/HG-208/extend",
        json={"approver": "lead.marcus@acme.io", "extend_minutes": 15},
    )
    assert peer_ext.status_code == 200
    hg_208_ext = next(ls for ls in peer_ext.json()["leases"] if ls["lease_id"] == "HG-208")
    assert hg_208_ext["duration_minutes"] == 75

    # 4. ZSP Trust Conversion Diffs + Convert Role to ZSP + Identity Temporal Profiles
    kms_role = next(
        r for r in dash["role_postures"] if r["role_name"] == "ProdPaymentsKMSAdmin"
    )
    assert kms_role["zsp_conversion"]["terraform_hcl"] != ""
    assert kms_role["zsp_conversion"]["after_trust_json"]["Statement"][0]["Sid"] == "HourglassZeroStandingPrivilegeBrokerOnly"

    conv = client.post("/api/v1/roles/ProdPaymentsKMSAdmin/convert-zsp")
    assert conv.status_code == 200
    assert conv.json()["kpis"]["standing_bypass_roles"] == 1

    identities = {i["principal"]: i for i in dash["identities"]}
    assert identities["dev.jordan@acme.io"]["trust_posture"] == "shadow_bypass"
    assert identities["sre.maya@acme.io"]["trust_posture"] == "drift_history"
    assert identities["sre.priya@acme.io"]["trust_posture"] == "clean_track_record"


def test_sha256_audit_chain_tamper_detection_clock_skew_and_hmac_webhooks(client: TestClient):
    dash = client.get("/api/v1/dashboard").json()

    # 1. Clock-skew boundary event (+22s, 7m CloudTrail delivery lag) is non-paging BOUNDARY_CLOCK_SKEW
    skew_ev = next(a for a in dash["activities"] if a["event_id"] == "evt-maya-skew-01")
    assert skew_ev["verdict"] == "BOUNDARY_CLOCK_SKEW"
    assert skew_ev["delta_seconds"] == 22
    assert skew_ev["delivery_lag_seconds"] == 398  # 7m - 22s = 398s delivery lag
    assert not any(al["event_id"] == "evt-maya-skew-01" for al in dash["alerts"])

    # 2. HMAC-SHA256 signed ChatOps & SOAR webhooks + replay window rejection
    lease_wh = client.get("/api/v1/leases/HG-209/webhook").json()
    ts = int(lease_wh["headers"]["X-Hourglass-Timestamp"])
    sig = lease_wh["headers"]["X-Hourglass-Signature-256"]
    canonical_body = json.dumps(lease_wh["body"], separators=(",", ":"), sort_keys=False)

    ok, _ = verify_webhook_signature(raw_body=canonical_body, timestamp=ts, signature=sig, now_epoch=ts + 15)
    assert ok is True

    # Tampered body fails HMAC verification
    tampered_ok, _ = verify_webhook_signature(
        raw_body=canonical_body.replace("HG-209", "HG-999"), timestamp=ts, signature=sig, now_epoch=ts + 15
    )
    assert tampered_ok is False

    # Replayed request > 300s old fails timestamp window check
    replay_ok, replay_reason = verify_webhook_signature(
        raw_body=canonical_body, timestamp=ts, signature=sig, now_epoch=ts + 600
    )
    assert replay_ok is False
    assert "replay window" in replay_reason

    alert_id = dash["alerts"][0]["id"]
    alert_wh = client.get(f"/api/v1/alerts/{alert_id}/webhook")
    assert alert_wh.status_code == 200
    assert alert_wh.json()["headers"]["X-Hourglass-Signature-256"].startswith("v0=")

    # 3. SHA-256 Hash-Chained Audit Ledger verifies intact, and pinpoints out-of-band DB tampering!
    chain_ok = client.get("/api/v1/audit/verify").json()
    assert chain_ok["valid"] is True
    assert chain_ok["entry_count"] >= 7

    # Simulate rogue DB admin mutating block #2 directly in SQLite
    override_fn = app.dependency_overrides[get_db]
    db_gen = override_fn()
    db = next(db_gen)
    try:
        block2 = db.get(AuditLedgerEntry, 2)
        assert block2 is not None
        block2.actor = "forged.approver@acme.io"
        db.commit()
    finally:
        db_gen.close()

    chain_tampered = client.get("/api/v1/audit/verify").json()
    assert chain_tampered["valid"] is False
    assert chain_tampered["broken_at_seq"] == 2
    assert "SHA-256 digest mismatch" in chain_tampered["failure_reason"]
