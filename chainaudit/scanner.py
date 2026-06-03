"""Top-level scan dispatcher.

Routes a path to the right scanner based on file extension. Returns a
single, normalised result dict. No global state mutation, no
sys.path hacks, no per-request temp leaks.
"""

from __future__ import annotations

from pathlib import Path

from . import chain_registry, evm_rules, evm_scanner, solana_scanner
from .ml.predictor import predictor


def _normalise_evm(path: Path) -> dict:
    chain = chain_registry.from_path(path)
    detectors = evm_scanner.scan(path)
    if detectors and detectors[0].get("_error"):
        return {
            "ok": False,
            "chain": chain,
            "error": detectors[0]["_error"],
            "findings": [],
            "risk_score": 0,
        }
    findings = _dedupe_by_rule_id(detectors)
    contract_size = path.stat().st_size if path.is_file() else 0
    loc = 0
    if path.is_file():
        try:
            loc = sum(1 for _ in path.open(errors="ignore"))
        except OSError:
            pass
    risk = evm_rules.compute_risk(findings)
    pred = predictor.predict(detectors, contract_size, lines_of_code=loc)
    if pred.severity is not None:
        for f in findings:
            f["ml_severity"] = pred.severity
            f["ml_confidence"] = round(pred.confidence, 3)
    return {
        "ok": True,
        "chain": chain,
        "findings": findings,
        "risk_score": risk,
    }


def _normalise_solana(path: Path) -> dict:
    findings = solana_scanner.scan(path)
    return {
        "ok": True,
        "chain": "solana",
        "findings": findings,
        "risk_score": _solana_risk(findings),
    }


def scan(path: Path) -> dict:
    path = path.resolve()
    if not path.exists():
        return {"ok": False, "chain": "ethereum", "error": f"{path} does not exist",
                "findings": [], "risk_score": 0}
    if path.suffix == ".rs":
        return _normalise_solana(path)
    return _normalise_evm(path)


def _dedupe_by_rule_id(detectors: list[dict]) -> list[dict]:
    return detectors  # evm_scanner already dedupes.


_SEVERITY_W = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10, "LOW": 3}


def _solana_risk(findings: list[dict]) -> int:
    score = 0
    for f in findings:
        score += _SEVERITY_W.get(f.get("severity", "LOW"), 3) * min(f.get("count", 1), 5)
    return min(score, 100)
