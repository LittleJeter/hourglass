"""CI validator for Hourglass Temporal Detection-as-Code rules and positive/negative YAML fixtures."""

from __future__ import annotations

import sys

import yaml

from app.detections.engine import TESTS_DIR, TemporalRule, load_rules, rule_matches_event


def validate_all() -> tuple[int, int]:
    rules = load_rules()
    if len(rules) < 10:
        raise AssertionError(f"Expected at least 10 temporal detection rules, found {len(rules)}")

    by_id: dict[str, TemporalRule] = {}
    for r in rules:
        if r.id in by_id:
            raise AssertionError(f"Duplicate rule ID: {r.id}")
        if not r.mitre_attack.technique_id.startswith("T"):
            raise AssertionError(f"Invalid MITRE technique ID on {r.id}: {r.mitre_attack.technique_id}")
        if not r.response_steps:
            raise AssertionError(f"Rule {r.id} missing analyst response_steps")
        by_id[r.id] = r

    total_cases = 0
    covered_rules: set[str] = set()
    for test_file in sorted(TESTS_DIR.glob("*.yaml")):
        suite = yaml.safe_load(test_file.read_text(encoding="utf-8"))
        rid = suite["rule_id"]
        if rid not in by_id:
            raise AssertionError(f"Test fixture {test_file.name} references unknown rule {rid}")
        rule = by_id[rid]
        cases = suite.get("cases") or []
        has_pos = any(c["should_match"] is True for c in cases)
        has_neg = any(c["should_match"] is False for c in cases)
        if not (has_pos and has_neg):
            raise AssertionError(f"Rule {rid} must include both positive and negative test cases")

        for case in cases:
            actual = rule_matches_event(rule, case["event"])
            expected = bool(case["should_match"])
            if actual != expected:
                raise AssertionError(
                    f"[{rid}::{case['name']}] expected should_match={expected}, got {actual}"
                )
            total_cases += 1
        covered_rules.add(rid)

    missing = set(by_id.keys()) - covered_rules
    if missing:
        raise AssertionError(f"Rules missing test fixtures: {sorted(missing)}")

    return len(rules), total_cases


def main() -> int:
    count_rules, count_cases = validate_all()
    print(f"Validated {count_rules} temporal rules across {count_cases} positive/negative fixture cases.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
