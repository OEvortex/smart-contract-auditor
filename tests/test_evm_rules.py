"""Tests for EVM rules: exact-match Slither mapping and CVSS math."""

from chainaudit import evm_rules


def test_exact_match_only():
    # The original substring matcher resolved "reentrancy-unlimited-gas"
    # to the generic reentrancy rule. Exact match should not.
    rule = evm_rules.from_slither("reentrancy-unlimited-gas")
    assert rule is not None
    assert rule.id == "reentrancy-unlimited-gas"
    assert rule.severity == "CRITICAL"


def test_unknown_check_returns_none():
    assert evm_rules.from_slither("not-a-real-check") is None
    assert evm_rules.from_slither("") is None


def test_cvss_bounds():
    rule = evm_rules._RULES["reentrancy"]
    score = evm_rules.cvss_base(rule)
    assert 0.0 <= score <= 10.0


def test_cvss_high_impact_higher_than_low():
    high = evm_rules.cvss_base(evm_rules._RULES["reentrancy"])
    low  = evm_rules.cvss_base(evm_rules._RULES["naming-convention"])
    assert high > low


def test_risk_score_empty():
    assert evm_rules.compute_risk([]) == 0


def test_risk_score_caps_at_100():
    findings = [{"rule_id": "reentrancy", "confidence": "High"}] * 200
    assert 0 < evm_rules.compute_risk(findings) <= 100
