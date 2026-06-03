"""End-to-end tests that require slither installed."""

from pathlib import Path

import pytest

from chainaudit import scanner


slither = pytest.importorskip("slither")


def test_reentrancy_sol_flags(reentrancy_sol: Path):
    result = scanner.scan(reentrancy_sol)
    assert result["ok"] is True
    ids = {f["rule_id"] for f in result["findings"]}
    assert "reentrancy-eth" in ids or "reentrancy-no-eth" in ids
    assert result["risk_score"] > 0


def test_tx_origin_sol_flags(tx_origin_sol: Path):
    result = scanner.scan(tx_origin_sol)
    assert result["ok"] is True
    ids = {f["rule_id"] for f in result["findings"]}
    assert "tx-origin" in ids


def test_clean_sol_may_have_lint_findings(clean_sol: Path):
    # A trivial contract may still pick up informational or
    # low-severity lint findings. We only assert no CRITICAL.
    result = scanner.scan(clean_sol)
    assert result["ok"] is True
    assert all(f["severity"] != "CRITICAL" for f in result["findings"])


def test_solana_unsafe_code_flags(solana_vuln: Path):
    result = scanner.scan(solana_vuln)
    assert result["ok"] is True
    ids = {f["rule_id"] for f in result["findings"]}
    # The fixture has AccountInfo authority, raw arithmetic, and an unchecked invoke.
    assert "missing-signer-check" in ids
    assert "integer-overflow" in ids


def test_solana_safe_code_clean(solana_safe: Path):
    result = scanner.scan(solana_safe)
    assert result["ok"] is True
    assert result["findings"] == []
