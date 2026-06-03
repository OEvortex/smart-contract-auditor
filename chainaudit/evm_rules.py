"""Slither → chainaudit rule mapping and risk scoring.

The mapping is exact-match by Slither check name. Substring matching was
tried and dropped because it would resolve "reentrancy-unlimited-gas" to
the generic reentrancy rule, silently mis-scoring findings.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable


SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    description: str
    fix: str
    chain: str = "evm"
    av: str = "network"          # network | local
    ac: str = "low"              # low | high
    pr: str = "none"             # none | low | high
    ui: str = "none"             # none | required
    c: str = "low"               # confidentiality impact
    i: str = "low"               # integrity impact
    a: str = "low"               # availability impact


_RULES: dict[str, Rule] = {
    "reentrancy": Rule(
        "reentrancy", "Reentrancy", "CRITICAL",
        "External call precedes state update; attacker can re-enter and drain funds.",
        "Apply checks-effects-interactions and a reentrancy guard, or update state before external calls.",
        av="network", ac="low", pr="none", ui="none", c="high", i="high", a="high",
    ),
    "reentrancy-eth": Rule(
        "reentrancy-eth", "Reentrancy (ETH)", "CRITICAL",
        "External call that forwards all gas precedes state update.",
        "Pull state update ahead of the external call, restrict gas with transfer/send or guard the function.",
        av="network", ac="low", pr="none", ui="none", c="high", i="high", a="high",
    ),
    "reentrancy-no-eth": Rule(
        "reentrancy-no-eth", "Reentrancy (No ETH)", "HIGH",
        "External call that does not transfer ETH precedes state update.",
        "Apply checks-effects-interactions.",
        av="network", ac="low", pr="none", ui="none", c="low", i="high", a="none",
    ),
    "reentrancy-benign": Rule(
        "reentrancy-benign", "Reentrancy (Benign)", "MEDIUM",
        "External call precedes state update but no value at risk.",
        "Apply CEI for hygiene; low real-world impact.",
        av="network", ac="high", pr="none", ui="none", c="none", i="low", a="none",
    ),
    "reentrancy-events": Rule(
        "reentrancy-events", "Reentrancy (Event Ordering)", "LOW",
        "Event emitted after external call; out-of-order on re-entry.",
        "Emit events after state changes, not before external calls.",
    ),
    "reentrancy-unlimited-gas": Rule(
        "reentrancy-unlimited-gas", "Reentrancy with Unlimited Gas", "CRITICAL",
        "External call forwards all gas to callee, enabling complex reentrant logic.",
        "Restrict gas (transfer/send) or guard the function.",
        av="network", ac="low", pr="none", ui="none", c="high", i="high", a="high",
    ),
    "controlled-delegatecall": Rule(
        "controlled-delegatecall", "Controlled Delegatecall", "CRITICAL",
        "Delegatecall target is user-controlled.",
        "Never accept a target from user input; store the implementation address in admin-only storage.",
        av="network", ac="low", pr="none", ui="none", c="high", i="high", a="high",
    ),
    "arbitrary-send-eth": Rule(
        "arbitrary-send-eth", "Arbitrary ETH Send", "HIGH",
        "Contract sends ETH to a destination supplied by an untrusted caller.",
        "Whitelist recipients or require multi-sig approval.",
        av="network", ac="low", pr="none", ui="none", c="none", i="high", a="none",
    ),
    "suicidal": Rule(
        "suicidal", "Unprotected Selfdestruct", "HIGH",
        "selfdestruct can be triggered by arbitrary callers.",
        "Restrict with onlyOwner/role check, or remove the call.",
        av="network", ac="low", pr="none", ui="none", c="none", i="high", a="high",
    ),
    "tx-origin": Rule(
        "tx-origin", "tx.origin Authentication", "HIGH",
        "tx.origin is used for authentication; vulnerable to phishing.",
        "Replace with msg.sender.",
        av="network", ac="high", pr="none", ui="required", c="high", i="high", a="none",
    ),
    "unchecked-transfer": Rule(
        "unchecked-transfer", "Unchecked ERC-20 Transfer", "HIGH",
        "Return value of transfer/transferFrom is ignored.",
        "Use OpenZeppelin's SafeERC20.",
        av="network", ac="low", pr="none", ui="none", c="none", i="high", a="low",
    ),
    "unchecked-lowlevel": Rule(
        "unchecked-lowlevel", "Unchecked Low-level Call", "HIGH",
        "Return value of a low-level call is ignored.",
        "Check the boolean return and revert on failure.",
        av="network", ac="low", pr="none", ui="none", c="none", i="low", a="low",
    ),
    "weak-prng": Rule(
        "weak-prng", "Weak PRNG", "HIGH",
        "Block variables (timestamp, number) used as randomness source.",
        "Use Chainlink VRF or a commit-reveal scheme.",
        av="network", ac="high", pr="none", ui="none", c="none", i="high", a="none",
    ),
    "access-control": Rule(
        "access-control", "Access Control Issue", "HIGH",
        "State-changing function lacks an access check.",
        "Add onlyOwner, role-based access, or a require on msg.sender.",
        av="network", ac="low", pr="none", ui="none", c="low", i="high", a="low",
    ),
    "timestamp": Rule(
        "timestamp", "Timestamp Dependence", "MEDIUM",
        "block.timestamp drives critical logic; validators can skew it within a window.",
        "Avoid tight time-windows, or use block.number with known rates.",
        av="network", ac="high", pr="none", ui="none", c="none", i="low", a="none",
    ),
    "unchecked-send": Rule(
        "unchecked-send", "Unchecked Send", "MEDIUM",
        "Return value of send() ignored.",
        "Check return value or replace with call().",
    ),
    "missing-zero-check": Rule(
        "missing-zero-check", "Missing Zero-address Check", "LOW",
        "Critical parameter accepted without zero-address validation.",
        "Add require(addr != address(0)).",
    ),
    "incorrect-equality": Rule(
        "incorrect-equality", "Strict Equality on Balance", "LOW",
        "Strict equality on a balance can trap funds on forced sends.",
        "Use > 0 checks instead of == 0.",
    ),
    "events-access": Rule(
        "events-access", "Missing Access Control Event", "LOW",
        "State-changing access function does not emit an event.",
        "Emit an event on every privileged state change.",
    ),
    "events-maths": Rule(
        "events-maths", "Missing Arithmetic Event", "LOW",
        "Function that mutates a numeric balance emits no event.",
        "Emit an event after the math operation.",
    ),
    "deprecated-standards": Rule(
        "deprecated-standards", "Deprecated Solidity Feature", "MEDIUM",
        "Contract uses throw / block.blockhash / sha3() / suicide().",
        "Replace with require()/revert(), blockhash(uint), keccak256(), selfdestruct.",
    ),
    "naming-convention": Rule(
        "naming-convention", "Naming Convention", "LOW",
        "Identifier does not follow Solidity style guide.",
        "Use PascalCase for contracts, camelCase for functions/variables.",
    ),
    "constant-function-asm": Rule(
        "constant-function-asm", "Constant Function Uses Assembly", "MEDIUM",
        "Function declared constant/view uses assembly that may write to memory.",
        "Audit the assembly block; consider marking non-constant.",
    ),
    "locked-ether": Rule(
        "locked-ether", "Locked Ether", "MEDIUM",
        "Contract can receive ETH but has no function to send it.",
        "Add a withdrawal path or revert on receive().",
    ),
    "msg-value-loop": Rule(
        "msg-value-loop", "msg.value in a Loop", "HIGH",
        "msg.value used inside a for/while loop; multi-spend risk.",
        "Pull msg.value out of the loop and account for it once.",
        av="network", ac="low", pr="none", ui="none", c="none", i="high", a="none",
    ),
    "divide-by-zero": Rule(
        "divide-by-zero", "Division by Zero", "MEDIUM",
        "Potential division by zero not guarded.",
        "Validate divisor is non-zero before dividing.",
    ),
}


SLITHER_MAP: dict[str, str] = {
    "arbitrary-send-eth":        "arbitrary-send-eth",
    "controlled-delegatecall":   "controlled-delegatecall",
    "delegatecall-loop":         "controlled-delegatecall",
    "msg-value-loop":            "msg-value-loop",
    "reentrancy-eth":            "reentrancy-eth",
    "reentrancy-no-eth":         "reentrancy-no-eth",
    "reentrancy-benign":         "reentrancy-benign",
    "reentrancy-events":         "reentrancy-events",
    "reentrancy-unlimited-gas":  "reentrancy-unlimited-gas",
    "suicidal":                  "suicidal",
    "tx-origin":                 "tx-origin",
    "unchecked-lowlevel":        "unchecked-lowlevel",
    "unchecked-send":            "unchecked-send",
    "unchecked-transfer":        "unchecked-transfer",
    "weak-prng":                 "weak-prng",
    "incorrect-equality":        "incorrect-equality",
    "shadowing-state":           "access-control",
    "shadowing-abstract":        "access-control",
    "constant-function-asm":     "constant-function-asm",
    "locked-ether":              "locked-ether",
    "divide-by-zero":            "divide-by-zero",
    "events-access":             "events-access",
    "events-maths":              "events-maths",
    "missing-zero-check":        "missing-zero-check",
    "timestamp":                 "timestamp",
    "assembly":                  "access-control",
    "low-level-calls":           "unchecked-lowlevel",
    "naming-convention":         "naming-convention",
    "solc-version":              "deprecated-standards",
    "pragma":                    "deprecated-standards",
    "out-of-order-retryable":    "reentrancy-eth",
    "missing-revert-on-fail":    "unchecked-lowlevel",
    "calls-loop":                "msg-value-loop",
    "unused-return":             "unchecked-lowlevel",
    "void-cst":                  "naming-convention",
    "abi-encode-encode-packed":  "deprecated-standards",
    "deprecated-standards":      "deprecated-standards",
    "missing-constructor":       "access-control",
    "unprotected-upgrade":       "access-control",
    "write-after-write":         "access-control",
    "enum-conversion":           "deprecated-standards",
    "storage-array":             "access-control",
    "tautological-compare":      "incorrect-equality",
    "tautology":                 "incorrect-equality",
    "calls-to-abicoded":         "deprecated-standards",
    "arbitrary-send":            "arbitrary-send-eth",
    "arbitrary-send-erc20":      "unchecked-transfer",
    "arbitrary-send-erc20-permit": "unchecked-transfer",
    "domain-separator-collision": "access-control",
    "immutable-states":          "naming-convention",
    "unimplemented-functions":   "access-control",
    "uninitialized-fptr-cst":    "access-control",
    "uninitialized-local":       "access-control",
    "uninitialized-storage":     "access-control",
    "weak-prng-solidity-keccak": "weak-prng",
    "codex":                     "reentrancy-eth",
}


def from_slither(check: str) -> Rule | None:
    if not check:
        return None
    rule_id = SLITHER_MAP.get(check.lower().strip())
    if rule_id is None:
        return None
    return _RULES.get(rule_id)


def get(rule_id: str) -> Rule | None:
    return _RULES.get(rule_id)


def all_rules() -> list[Rule]:
    return list(_RULES.values())


# CVSS 3.1 base score (impact + exploitability), no environmental metrics.

_AV = {"network": 0.85, "local": 0.55}
_AC = {"low": 0.77, "high": 0.44}
_PR = {"none": 0.85, "low": 0.62, "high": 0.27, "none_conf": 0.85}
_UI = {"none": 0.85, "required": 0.62}
_CIA = {"none": 0.0, "low": 0.22, "high": 0.56}


def cvss_base(rule: Rule) -> float:
    """CVSS 3.1 base score, scope unchanged."""
    one_minus = 1.0
    for v in (rule.c, rule.i, rule.a):
        one_minus *= 1.0 - _CIA.get(v, 0.0)
    iss = 1.0 - one_minus
    impact = 6.42 * iss
    if impact == 0:
        return 0.0
    exploit = 8.22 * _AV[rule.av] * _AC[rule.ac] * _PR[rule.pr] * _UI[rule.ui]
    return round(min(impact + exploit, 10.0), 1)


_CONFIDENCE_W = {"High": 1.0, "Medium": 0.6, "Low": 0.3}


def compute_risk(findings: Iterable[dict]) -> int:
    """Aggregate findings into a 0-100 risk score.

    Each finding contributes cvss * confidence. Aggregation uses a soft cap
    so the score is bounded and stays interpretable: total = 100 * (1 - e^(-sum/40)).
    """
    total = 0.0
    for f in findings:
        rule_id = f.get("rule_id") or ""
        rule = get(rule_id) or _RULES.get(SLITHER_MAP.get(f.get("check", "").lower(), ""))
        if rule is None:
            continue
        conf_w = _CONFIDENCE_W.get(f.get("confidence", "Medium"), 0.6)
        total += cvss_base(rule) * conf_w
    if total <= 0:
        return 0
    return min(int(round(100.0 * (1.0 - math.exp(-total / 40.0)))), 100)
