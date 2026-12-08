import pytest
import yaml

from app.detections.engine import TESTS_DIR, load_rules, rule_matches_event
from app.detections.validate_rules import validate_all


def test_validate_all_temporal_rules():
    rule_count, case_count = validate_all()
    assert rule_count == 10
    assert case_count >= 20


def _collect_fixture_cases():
    by_id = {r.id: r for r in load_rules()}
    items = []
    for path in sorted(TESTS_DIR.glob("*.yaml")):
        suite = yaml.safe_load(path.read_text(encoding="utf-8"))
        rule = by_id[suite["rule_id"]]
        for case in suite["cases"]:
            items.append(pytest.param(rule, case, id=f"{rule.id}::{case['name']}"))
    return items


@pytest.mark.parametrize(("rule", "case"), _collect_fixture_cases())
def test_temporal_rule_fixture_case(rule, case):
    assert rule_matches_event(rule, case["event"]) is bool(case["should_match"])
