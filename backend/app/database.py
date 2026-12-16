from collections.abc import Generator
from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from app.config import settings


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class ScenarioState(Base):
    __tablename__ = "scenario_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    active_slug: Mapped[str] = mapped_column(String(64), default="incident_drift_mix")
    seeded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AccessLease(Base):
    __tablename__ = "access_leases"

    lease_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    principal: Mapped[str] = mapped_column(String(128), index=True)
    role_name: Mapped[str] = mapped_column(String(128), index=True)
    role_arn: Mapped[str] = mapped_column(String(256), index=True)
    account_id: Mapped[str] = mapped_column(String(32), default="111122223333")
    tier: Mapped[str] = mapped_column(String(32), default="tier0_prod")  # tier0_prod | prod_scoped | staging
    status: Mapped[str] = mapped_column(String(32), index=True)  # pending | active | expired | revoked | denied
    ticket_id: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text)
    requested_by: Mapped[str] = mapped_column(String(128))
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    duration_minutes: Mapped[int] = mapped_column(Integer, default=60)
    allowed_actions: Mapped[list] = mapped_column(JSON, default=list)
    allowed_resources: Mapped[list] = mapped_column(JSON, default=list)
    allowed_cidrs: Mapped[list] = mapped_column(JSON, default=list)
    require_mfa: Mapped[bool] = mapped_column(Boolean, default=True)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoke_policy_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    is_break_glass: Mapped[bool] = mapped_column(Boolean, default=False)
    retro_audit_status: Mapped[str] = mapped_column(String(32), default="not_required")
    retro_audited_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    retro_audit_notes: Mapped[str] = mapped_column(Text, default="")
    audit_trail: Mapped[list] = mapped_column(JSON, default=list)


class CloudTrailActivity(Base):
    __tablename__ = "cloudtrail_activities"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    principal: Mapped[str] = mapped_column(String(128), index=True)
    role_name: Mapped[str] = mapped_column(String(128), index=True)
    role_arn: Mapped[str] = mapped_column(String(256), index=True)
    account_id: Mapped[str] = mapped_column(String(32), default="111122223333")
    action: Mapped[str] = mapped_column(String(128), index=True)
    resource_arn: Mapped[str] = mapped_column(String(512), default="*")
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(256), nullable=True)
    mfa_authenticated: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    session_issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    read_only: Mapped[bool] = mapped_column(Boolean, default=False)
    verdict: Mapped[str] = mapped_column(String(48), index=True)
    verdict_reason: Mapped[str] = mapped_column(Text)
    context_assurance: Mapped[str] = mapped_column(String(32), default="verified")
    matched_lease_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    delta_seconds: Mapped[int] = mapped_column(Integer, default=0)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    delivery_lag_seconds: Mapped[int] = mapped_column(Integer, default=0)
    raw_event: Mapped[dict] = mapped_column(JSON)


class ViolationAlert(Base):
    __tablename__ = "violation_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), index=True)
    lease_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    rule_id: Mapped[str] = mapped_column(String(32), index=True)
    rule_name: Mapped[str] = mapped_column(String(160))
    severity: Mapped[str] = mapped_column(String(24), index=True)
    verdict: Mapped[str] = mapped_column(String(48), index=True)
    mitre_tactic: Mapped[str] = mapped_column(String(64))
    mitre_technique: Mapped[str] = mapped_column(String(32))
    principal: Mapped[str] = mapped_column(String(128), index=True)
    role_name: Mapped[str] = mapped_column(String(128))
    role_arn: Mapped[str] = mapped_column(String(256))
    action: Mapped[str] = mapped_column(String(128))
    resource_arn: Mapped[str] = mapped_column(String(512))
    delta_seconds: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text)
    remediation_cli: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(32), default="open", index=True)  # open | investigating | resolved
    analyst_notes: Mapped[str] = mapped_column(Text, default="")
    actions_taken: Mapped[list] = mapped_column(JSON, default=list)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RolePosture(Base):
    __tablename__ = "role_postures"

    role_arn: Mapped[str] = mapped_column(String(256), primary_key=True)
    role_name: Mapped[str] = mapped_column(String(128))
    account_id: Mapped[str] = mapped_column(String(32), default="111122223333")
    tier: Mapped[str] = mapped_column(String(32))
    access_model: Mapped[str] = mapped_column(String(32))  # jit_enforced | standing_bypass_risk
    standing_principals: Mapped[list] = mapped_column(JSON, default=list)
    max_lease_minutes: Mapped[int] = mapped_column(Integer, default=60)
    requires_dual_control: Mapped[bool] = mapped_column(Boolean, default=True)
    recommended_fix: Mapped[str] = mapped_column(Text, default="")


class RuleToggle(Base):
    __tablename__ = "rule_toggles"

    rule_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AuditLedgerEntry(Base):
    __tablename__ = "audit_ledger_entries"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True)
    lease_id: Mapped[str] = mapped_column(String(32), index=True)
    action: Mapped[str] = mapped_column(String(48))
    actor: Mapped[str] = mapped_column(String(128))
    recorded_at: Mapped[str] = mapped_column(String(40))
    scope_digest: Mapped[str] = mapped_column(String(64))
    note: Mapped[str] = mapped_column(Text)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), index=True)


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
