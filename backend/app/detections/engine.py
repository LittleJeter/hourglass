"""Deterministic Temporal Detection-as-Code rule loader, evaluator, and Sigma transpiler."""

from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

DETECTIONS_DIR = Path(__file__).resolve().parent.parent.parent / "detections"
RULES_DIR = DETECTIONS_DIR / "rules"
TESTS_DIR = DETECTIONS_DIR / "tests"


class MitreRef(BaseModel):
    tactic: str
    technique_id: str
    technique_name: str


class RuleMatchSpec(BaseModel):
    verdicts: list[str] = Field(default_factory=list)
    action_patterns: list[str] = Field(default_factory=list)
    exclude_action_patterns: list[str] = Field(default_factory=list)
    min_delta_seconds: int | None = None
    require_unverified_or_false_mfa: bool = False


class TemporalRule(BaseModel):
    id: str
    name: str
    description: str
    severity: Literal["critical", "high", "medium", "low"]
    enabled_by_default: bool = True
    mitre_attack: MitreRef
    match: RuleMatchSpec
    rationale: str
    false_positives: list[str] = Field(default_factory=list)
    response_steps: list[str] = Field(default_factory=list)
    source_file: str = ""
    raw_yaml: str = ""


def load_rules() -> list[TemporalRule]:
    rules: list[TemporalRule] = []
    for path in sorted(RULES_DIR.glob("*.yaml")):
        raw = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw)
        rule = TemporalRule.model_validate({**data, "source_file": path.name, "raw_yaml": raw})
        rules.append(rule)
    return rules


def rule_matches_event(rule: TemporalRule, enriched_event: dict[str, Any]) -> bool:
    """Evaluate `rule` against a normalized & temporal-reconciled CloudTrail activity dict."""
    m = rule.match
    verdict = str(enriched_event.get("verdict") or "")
    action = str(enriched_event.get("action") or "")
    al = action.lower()

    if m.verdicts and verdict not in m.verdicts:
        return False

    if m.action_patterns and not any(fnmatchcase(al, pat.lower()) for pat in m.action_patterns):
        return False

    if m.exclude_action_patterns and any(
        fnmatchcase(al, pat.lower()) for pat in m.exclude_action_patterns
    ):
        return False

    if m.min_delta_seconds is not None:
        delta = abs(int(enriched_event.get("delta_seconds") or 0))
        if delta < m.min_delta_seconds:
            return False

    if m.require_unverified_or_false_mfa:
        mfa = enriched_event.get("mfa_authenticated")
        ctx = enriched_event.get("context_assurance")
        if mfa is True and ctx == "verified":
            return False

    return True


def evaluate_rules_for_event(
    enriched_event: dict[str, Any], active_rules: list[TemporalRule]
) -> list[TemporalRule]:
    return [r for r in active_rules if rule_matches_event(r, enriched_event)]


def to_sigma(rule: TemporalRule) -> str:
    """Transpile a TemporalRule into portable Sigma YAML for SIEM correlation."""
    selection: dict[str, Any] = {}
    if rule.match.action_patterns:
        events = [p.split(":", 1)[-1] for p in rule.match.action_patterns]
        selection["eventName"] = events[0] if len(events) == 1 else events
    if rule.match.verdicts:
        selection["hourglass.temporal_verdict"] = (
            rule.match.verdicts[0] if len(rule.match.verdicts) == 1 else rule.match.verdicts
        )
    if rule.match.min_delta_seconds is not None:
        selection["hourglass.delta_seconds|gte"] = rule.match.min_delta_seconds
    if rule.match.require_unverified_or_false_mfa:
        selection["userIdentity.sessionContext.attributes.mfaAuthenticated|neq"] = "true"
    if not selection:
        selection["eventSource|endswith"] = ".amazonaws.com"

    sigma_doc = {
        "title": f"{rule.id} — {rule.name}",
        "id": f"hourglass-{rule.id.lower()}",
        "status": "experimental",
        "description": rule.description,
        "logsource": {"product": "aws", "service": "cloudtrail"},
        "detection": {
            "selection": selection,
            "condition": "selection",
        },
        "falsepositives": rule.false_positives or ["Emergency break-glass maintenance pending retroactive ticket attachment"],
        "level": rule.severity,
        "tags": [
            f"attack.{rule.mitre_attack.tactic.lower().replace(' ', '_')}",
            f"attack.{rule.mitre_attack.technique_id.lower()}",
        ],
    }
    return yaml.safe_dump(sigma_doc, sort_keys=False)
