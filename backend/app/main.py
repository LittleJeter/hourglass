from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Body, Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.database import Base, RuleToggle, SessionLocal, engine, get_db
from app.detections.engine import load_rules
from app.leases.audit_chain import verify_audit_chain
from app.leases.broker import (
    approve_lease,
    complete_retro_audit,
    create_lease_request,
    deny_lease,
    extend_lease,
    revoke_lease,
)
from app.service import (
    build_dashboard,
    build_governance_report,
    convert_role_to_zsp,
    get_alert_webhook_preview,
    get_lease_webhook_preview,
    ingest_raw_cloudtrail,
    list_rules_payload,
    load_scenario,
    reevaluate_all_activities,
    seed_defaults,
    update_alert_triage,
)


def bootstrap() -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_defaults(db)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    bootstrap()
    yield


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Hourglass — Just-in-Time Cloud Access Broker & Temporal SOC Drift Monitor",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class LeaseRequestBody(BaseModel):
    principal: str
    role_name: str
    role_arn: str | None = None
    account_id: str = "111122223333"
    tier: str = "tier0_prod"
    ticket_id: str
    reason: str = ""
    duration_minutes: int = 60
    allowed_actions: list[str] = Field(default_factory=list)
    allowed_resources: list[str] = Field(default_factory=lambda: ["*"])
    allowed_cidrs: list[str] = Field(default_factory=list)
    require_mfa: bool = True
    is_break_glass: bool = False


class LeaseExtendBody(BaseModel):
    approver: str
    extend_minutes: int = 15
    reason: str = "Incident remediation extending past initial TTL"


class LeaseRetroAuditBody(BaseModel):
    reviewer: str
    notes: str = "Verified Flight Recorder call log against SEV-1 incident timeline"


class LeaseApproveBody(BaseModel):
    approver: str


class LeaseDenyBody(BaseModel):
    reviewer: str = "sec.reviewer@acme.io"
    reason: str = "Scope exceeds ticket justification"


class LeaseRevokeBody(BaseModel):
    actor: str = "soc.oncall@acme.io"
    reason: str = "Emergency SOC kill-switch — invalidating active STS tokens"


class AlertTriageBody(BaseModel):
    status: str | None = None
    analyst_notes: str | None = None
    execute_kill_switch: bool = False
    actor: str = "soc.oncall@acme.io"


class RuleToggleBody(BaseModel):
    enabled: bool


class CloudTrailIngestBody(BaseModel):
    payload: str | dict[str, Any] | list[dict[str, Any]]


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": settings.app_name}


@app.get("/api/v1/dashboard")
def api_dashboard(db: Session = Depends(get_db)) -> dict[str, Any]:
    return build_dashboard(db)


@app.post("/api/v1/scenarios/{slug}/activate")
def api_activate_scenario(slug: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        load_scenario(db, slug, reset_rules=False)
        return build_dashboard(db)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/scenarios/{slug}/reset")
def api_reset_scenario(slug: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        load_scenario(db, slug, reset_rules=True)
        return build_dashboard(db)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/leases")
def api_create_lease(payload: LeaseRequestBody, db: Session = Depends(get_db)) -> dict[str, Any]:
    role_arn = payload.role_arn or f"arn:aws:iam::{payload.account_id}:role/{payload.role_name}"
    try:
        create_lease_request(
            db,
            principal=payload.principal,
            role_name=payload.role_name,
            role_arn=role_arn,
            account_id=payload.account_id,
            tier=payload.tier,
            ticket_id=payload.ticket_id,
            reason=payload.reason,
            duration_minutes=payload.duration_minutes,
            allowed_actions=payload.allowed_actions,
            allowed_resources=payload.allowed_resources,
            allowed_cidrs=payload.allowed_cidrs,
            require_mfa=payload.require_mfa,
            is_break_glass=payload.is_break_glass,
        )
        if payload.is_break_glass:
            reevaluate_all_activities(db)
        return build_dashboard(db)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/leases/{lease_id}/approve")
def api_approve_lease(
    lease_id: str, payload: LeaseApproveBody, db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        approve_lease(db, lease_id=lease_id, approver=payload.approver)
        reevaluate_all_activities(db)
        return build_dashboard(db)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/leases/{lease_id}/deny")
def api_deny_lease(
    lease_id: str, payload: LeaseDenyBody = Body(default=LeaseDenyBody()), db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        deny_lease(db, lease_id=lease_id, reviewer=payload.reviewer, reason=payload.reason)
        return build_dashboard(db)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/leases/{lease_id}/revoke")
def api_revoke_lease(
    lease_id: str, payload: LeaseRevokeBody = Body(default=LeaseRevokeBody()), db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        revoke_lease(db, lease_id=lease_id, actor=payload.actor, reason=payload.reason)
        reevaluate_all_activities(db)
        return build_dashboard(db)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/leases/{lease_id}/extend")
def api_extend_lease(
    lease_id: str, payload: LeaseExtendBody, db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        extend_lease(
            db,
            lease_id=lease_id,
            approver=payload.approver,
            extend_minutes=payload.extend_minutes,
            reason=payload.reason,
        )
        reevaluate_all_activities(db)
        return build_dashboard(db)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/leases/{lease_id}/retro-audit")
def api_retro_audit_lease(
    lease_id: str, payload: LeaseRetroAuditBody, db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        complete_retro_audit(
            db,
            lease_id=lease_id,
            reviewer=payload.reviewer,
            notes=payload.notes,
        )
        return build_dashboard(db)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/roles/{role_name}/convert-zsp")
def api_convert_role_zsp(role_name: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return convert_role_to_zsp(db, role_name)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.patch("/api/v1/alerts/{alert_id}")
def api_triage_alert(
    alert_id: int, payload: AlertTriageBody, db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        return update_alert_triage(
            db,
            alert_id=alert_id,
            status=payload.status,
            analyst_notes=payload.analyst_notes,
            execute_kill_switch=payload.execute_kill_switch,
            actor=payload.actor,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/rules")
def api_list_rules(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return list_rules_payload(db)


@app.patch("/api/v1/rules/{rule_id}/toggle")
def api_toggle_rule(
    rule_id: str, payload: RuleToggleBody, db: Session = Depends(get_db)
) -> dict[str, Any]:
    valid_ids = {r.id for r in load_rules()}
    if rule_id not in valid_ids:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found")
    toggle = db.get(RuleToggle, rule_id)
    if toggle is None:
        db.add(RuleToggle(rule_id=rule_id, enabled=payload.enabled))
    else:
        toggle.enabled = payload.enabled
    db.commit()
    reevaluate_all_activities(db)
    return {"rule_id": rule_id, "enabled": payload.enabled, "dashboard": build_dashboard(db)}


@app.post("/api/v1/events/ingest")
def api_ingest_events(payload: CloudTrailIngestBody, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        stats = ingest_raw_cloudtrail(db, payload.payload)
        return {**stats, "dashboard": build_dashboard(db)}
    except (ValueError, Exception) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/events/upload")
async def api_upload_events(
    file: UploadFile = File(...), db: Session = Depends(get_db)
) -> dict[str, Any]:
    raw_bytes = await file.read()
    if len(raw_bytes) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"Exceeds {settings.max_upload_mb} MB limit")
    try:
        stats = ingest_raw_cloudtrail(db, raw_bytes.decode("utf-8"))
        return {**stats, "dashboard": build_dashboard(db)}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/export/report")
def api_export_report(db: Session = Depends(get_db)) -> dict[str, Any]:
    return build_governance_report(db)


@app.get("/api/v1/audit/verify")
def api_verify_audit_chain(db: Session = Depends(get_db)) -> dict[str, Any]:
    return verify_audit_chain(db)


@app.get("/api/v1/leases/{lease_id}/webhook")
def api_lease_webhook(lease_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return get_lease_webhook_preview(db, lease_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/v1/alerts/{alert_id}/webhook")
def api_alert_webhook(alert_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return get_alert_webhook_preview(db, alert_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if FRONTEND_DIST.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIST), html=True), name="frontend")
