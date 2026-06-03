"""Feature extraction for the exploitability classifier.

The model is trained on (slither_check, impact, confidence, contract_size,
detector_count) → (smartbugs_category, severity) pairs. This is a small
feature space, intentionally: it is enough to learn which Slither
detectors correlate with the SmartBugs ground truth and which detectors
are mostly noise.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..evm_rules import SLITHER_MAP


# Slither checks we observed on the SmartBugs corpus. We freeze the
# vocabulary at training time so inference uses the same columns.
CHECK_VOCAB: tuple[str, ...] = tuple(sorted({
    "reentrancy-eth", "reentrancy-no-eth", "reentrancy-benign",
    "reentrancy-events", "reentrancy-unlimited-gas",
    "arbitrary-send-eth", "controlled-delegatecall", "delegatecall-loop",
    "suicidal", "tx-origin",
    "unchecked-lowlevel", "unchecked-send", "unchecked-transfer",
    "weak-prng", "incorrect-equality", "divide-by-zero",
    "msg-value-loop", "locked-ether", "constant-function-asm",
    "events-access", "events-maths", "missing-zero-check",
    "timestamp", "naming-convention", "assembly",
    "shadowing-state", "shadowing-abstract",
    "uninitialized-local", "uninitialized-storage", "uninitialized-fptr-cst",
    "unused-return", "solc-version", "pragma",
    "immutable-states", "void-cst", "calls-loop", "low-level-calls",
    "out-of-order-retryable", "domain-separator-collision",
    "abi-encode-encode-packed", "tautological-compare", "tautology",
    "deprecated-standards", "abi-decoding-loop", "encode-packed-collision",
    "enum-conversion", "erc20-indexed", "erc20-interface",
    "erc721-interface", "incorrect-exponentiation", "incorrect-return",
    "locked-ether", "mapping-deletion", "missing-constructor",
    "multiple-constructors", "name-reused", "protected-vars",
    "public-mappings-nested", "redundant-statements", "return-bomb",
    "return-leave", "reused-constructor", "rtlo", "shadowing-builtin",
    "similar-names", "storage-array", "tautological-compare",
    "tautological-gt", "tautological-ge", "tautological-lt", "tautological-le",
    "tautological-min-max", "tautological-and", "tautological-or",
    "unchecked-transfer", "unimplemented-functions", "unprotected-upgrade",
    "void-cst", "weak-prng-solidity-keccak", "write-after-write",
}))

CHECK_INDEX = {c: i for i, c in enumerate(CHECK_VOCAB)}


# SmartBugs category → severity bucket. Categories are merged into four
# buckets so the classifier has a balanced, multi-class target. The
# mapping is fixed and reviewed manually.
CATEGORY_SEVERITY = {
    "reentrancy":                 "CRITICAL",
    "access_control":             "HIGH",
    "arithmetic":                 "HIGH",
    "unchecked_low_level_calls":  "HIGH",
    "bad_randomness":             "MEDIUM",
    "denial_of_service":          "MEDIUM",
    "front_running":              "MEDIUM",
    "time_manipulation":          "MEDIUM",
    "short_addresses":            "LOW",
    "other":                      "LOW",
}
SEVERITY_CLASSES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_INDEX = {s: i for i, s in enumerate(SEVERITY_CLASSES)}


def _pragma_version(path: Path) -> str:
    try:
        src = path.read_text(errors="ignore")
    except OSError:
        return "0.8.24"
    m = re.search(r"pragma\s+solidity\s+[\^>=<]*(\d+\.\d+\.\d+)", src)
    if m:
        return m.group(1)
    return "0.4.22"


EXT_COLS: tuple[str, ...] = (
    "impact_max", "conf_max", "contract_size", "num_detectors",
    "num_high_impact", "num_medium_impact", "num_low_impact",
    "num_distinct_checks", "max_element_count", "lines_of_code",
)


def detectors_to_row(
    detectors: list[dict],
    contract_size: int,
    lines_of_code: int = 0,
) -> list[float]:
    """Convert a Slither detector list to a fixed-length feature vector.

    Vector layout:
      [ check_indicator_0, ..., check_indicator_N-1,
        impact_max, conf_max, contract_size, num_detectors,
        num_high_impact, num_medium_impact, num_low_impact,
        num_distinct_checks, max_element_count, lines_of_code ]
    """
    row = [0.0] * (len(CHECK_VOCAB) + len(EXT_COLS))
    impact_rank = {"High": 3, "Medium": 2, "Low": 1, "Informational": 0, "Optimization": 0}
    conf_rank = {"High": 3, "Medium": 2, "Low": 1}

    n_high = n_med = n_low = 0
    distinct: set[str] = set()
    max_elements = 0
    n_ext_calls = 0
    for d in detectors:
        check = (d.get("check") or "").lower().strip()
        idx = CHECK_INDEX.get(check)
        if idx is not None:
            row[idx] = 1.0
            distinct.add(check)
        r = impact_rank.get(d.get("impact", "Low"), 0)
        if r > row[len(CHECK_VOCAB)]:
            row[len(CHECK_VOCAB)] = float(r)
        if d.get("impact") == "High":
            n_high += 1
        elif d.get("impact") == "Medium":
            n_med += 1
        elif d.get("impact") == "Low":
            n_low += 1
        c = conf_rank.get(d.get("confidence", "Medium"), 2)
        if c > row[len(CHECK_VOCAB) + 1]:
            row[len(CHECK_VOCAB) + 1] = float(c)
        for el in d.get("elements") or []:
            n = (el.get("name") or "").lower()
            if "external_calls" in n or "low_level_calls" in n:
                n_ext_calls += 1
        n_el = len(d.get("elements") or [])
        if n_el > max_elements:
            max_elements = n_el

    row[len(CHECK_VOCAB) + 2] = float(contract_size)
    row[len(CHECK_VOCAB) + 3] = float(len(detectors))
    row[len(CHECK_VOCAB) + 4] = float(n_high)
    row[len(CHECK_VOCAB) + 5] = float(n_med)
    row[len(CHECK_VOCAB) + 6] = float(n_low)
    row[len(CHECK_VOCAB) + 7] = float(len(distinct))
    row[len(CHECK_VOCAB) + 8] = float(max_elements)
    row[len(CHECK_VOCAB) + 9] = float(lines_of_code)
    return row


def feature_columns() -> list[str]:
    return list(CHECK_VOCAB) + list(EXT_COLS)
