"""Solana / Anchor vulnerability rules with regex detectors.

Each rule owns:
  - regex patterns that indicate the vulnerability
  - regex patterns that indicate safe usage (Anchor types, requires, etc.)
  - severity bucket

A finding is emitted when the trigger count is strictly greater than the
safe-usage count. This is the count-vs-count logic the original repo
commented out and then admitted was wrong; the count check is the right
trade-off for inline Anchor code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str          # CRITICAL | HIGH | MEDIUM | LOW
    category: str
    description: str
    fix: str
    patterns: tuple[str, ...]
    safe_patterns: tuple[str, ...] = ()


_RULES: tuple[Rule, ...] = (
    Rule(
        "missing-signer-check", "Missing Signer Check", "CRITICAL", "access-control",
        "Authority account declared as raw AccountInfo instead of Signer.",
        "Use Signer<'info> or check account.is_signer explicitly.",
        (r"pub\s+\w+\s*:\s*AccountInfo<'info>",),
        (r"Signer<'info>", r"\.is_signer", r"#\[account\(.*signer.*\)\]",
         r"require!\(.*\.is_signer", r"has_one\s*="),
    ),
    Rule(
        "missing-owner-check", "Missing Owner Check", "CRITICAL", "access-control",
        "Account data is read or written without checking that account.owner == expected_program.",
        "Use Account<'info, T> (which checks the discriminator and owner) or "
        "require_keys_eq!(account.owner, expected_program::id()).",
        (r"try_from_slice", r"\.data\.borrow\(\)"),
        (r"Account<'info", r"\.owner\s*==", r"require_keys_eq!.*owner"),
    ),
    Rule(
        "arbitrary-cpi", "Arbitrary CPI", "CRITICAL", "cpi",
        "invoke/invoke_signed uses a program id pulled from instruction accounts.",
        "Validate the program id with require_keys_eq!(..., anchor_spl::token::ID).",
        (r"\binvoke\s*\(", r"\binvoke_signed\s*\("),
        (r"require_keys_eq!.*program", r"Program<'info", r"token::ID", r"system_program::ID"),
    ),
    Rule(
        "account-data-injection", "Account Data Injection", "CRITICAL", "access-control",
        "Account deserialised without discriminator check.",
        "Use Account<'info, T> (8-byte discriminator) or verify manually.",
        (r"try_from_slice\s*\(", r"unpack_unchecked\s*\("),
        (r"Account<'info", r"discriminator", r"AccountDeserialize", r"AnchorDeserialize"),
    ),
    Rule(
        "integer-overflow", "Integer Overflow / Underflow", "HIGH", "arithmetic",
        "Arithmetic on integer types without checked_/saturating_/overflow-checks=true.",
        "Use checked_add/checked_sub/checked_mul or enable overflow-checks = true in Cargo.toml.",
        (r"[^\s=!<>+\-*/]\s*(\+|-|\*)=\s*[^\s=!<>+\-*/]",
         r"\b\w+\.\w+(?:\.\w+)*\s*\+\s*\w+",
         r"\b\w+\.\w+(?:\.\w+)*\s*-\s*\w+",
         r"\b\w+\.\w+(?:\.\w+)*\s*\*\s*\w+"),
        (r"checked_add", r"checked_sub", r"checked_mul",
         r"saturating_add", r"saturating_sub", r"saturating_mul",
         r"overflow-checks\s*=\s*true", r"wrapping_add", r"wrapping_sub"),
    ),
    Rule(
        "unsafe-code", "Unsafe Rust Block", "HIGH", "memory-safety",
        "unsafe block bypasses Rust's safety guarantees.",
        "Remove or wrap with documented safety invariants.",
        (r"\bunsafe\s*\{", r"\bunsafe\s+fn\b"),
        (),
    ),
    Rule(
        "reentrancy-cpi", "CPI Reentrancy", "HIGH", "cpi",
        "CPI invoked before local state update; reentrancy through the callee possible.",
        "Update state before CPI, follow checks-effects-interactions.",
        (r"\binvoke\s*\(", r"\binvoke_signed\s*\("),
        (r"//\s*CEI", r"//\s*checks.*effects.*interactions"),
    ),
    Rule(
        "insecure-randomness", "Insecure Randomness", "HIGH", "cryptography",
        "Clock / slot / recent_blockhash used as randomness source.",
        "Use Switchboard VRF or Chainlink VRF; never use Clock::get() for randomness.",
        (r"Clock::get\s*\(\s*\)", r"\.unix_timestamp", r"recent_blockhash"),
        (r"VRF", r"switchboard", r"chainlink.*random"),
    ),
    Rule(
        "account-confusion", "Account Confusion", "HIGH", "access-control",
        "Single account type used for multiple purposes without discriminator.",
        "Tag accounts with discriminators; use Account<'info, T> per purpose.",
        (r"try_from_slice\s*\(",),
        (r"#\[account\]", r"Account<'info", r"discriminator"),
    ),
    Rule(
        "bump-seed-canonicalization", "Non-canonical Bump Seed", "HIGH", "pda",
        "PDA uses a user-supplied bump instead of the canonical bump.",
        "Use find_program_address and store the canonical bump in the account.",
        (r"create_program_address\s*\(", r"Pubkey::create_program_address"),
        (r"find_program_address", r"canonical_bump", r"#\[account\(.*bump\s*="),
    ),
    Rule(
        "missing-rent-exemption", "Missing Rent Exemption", "MEDIUM", "account-management",
        "Account created without verifying rent-exempt lamports.",
        "Use Rent::get()?.minimum_balance(...) or #[account(init)].",
        (r"create_account\s*\(", r"system_instruction::create_account"),
        (r"rent\.minimum_balance", r"Rent::get\s*\(\s*\)", r"is_exempt", r"#\[account\(.*init"),
    ),
    Rule(
        "unvalidated-account-data", "Unvalidated Account Data", "MEDIUM", "validation",
        "Account fields used without constraint checks.",
        "Add Anchor constraints (#[account(constraint = ...)]) or manual require!s.",
        (r"ctx\.accounts\.\w+\.to_account_info\s*\(\s*\)", r"AccountInfo>"),
        (r"require!\s*\(", r"require_gte!\s*\(", r"require_eq!\s*\(",
         r"#\[account\(.*constraint", r"#\[account\(.*has_one", r"#\[account\(.*owner"),
    ),
    Rule(
        "missing-close-account", "Missing Close Account", "LOW", "account-management",
        "An account is created and a clear/zero-out pattern appears in the same source, "
        "but the init macro is missing a close = destination clause.",
        "Use #[account(close = destination)] to reclaim lamports when the account is no longer needed.",
        # AND logic: an init AND either a zero-fill or a vec-truncate pattern.
        (r"(?=#\[account[^\n]*\binit\b)[\s\S]{0,400}?(\*\w+\s*=\s*0|\.fill\s*\(\s*0\s*\))",),
        (r"close\s*=", r"#\[account[^\n]*\bclose\b"),
    ),
    Rule(
        "pdas-not-validated", "PDA Seeds Not Validated", "MEDIUM", "pda",
        "PDA derived from user input but the derived address is not asserted equal to the expected account.",
        "Use #[account(seeds = [...], bump)] which validates the derived PDA.",
        (r"Pubkey::create_program_address", r"seeds\s*=\s*&\[", r"create_program_address\s*\("),
        (r"#\[account\(.*seeds", r"find_program_address"),
    ),
    Rule(
        "token-account-owner-check", "Token Account Owner Not Verified", "MEDIUM", "access-control",
        "Token account used without checking mint/owner/authority.",
        "Use #[account(token::authority = ...)] or check account.owner and mint.",
        (r"\bTokenAccount\b", r"spl_token", r"token::transfer"),
        (r"token::authority", r"has_one\s*=", r"constraint.*authority"),
    ),
    Rule(
        "duplicate-mutable-accounts", "Duplicate Mutable Accounts", "MEDIUM", "access-control",
        "Two #[account(mut)] accounts that may alias to the same key.",
        "Add constraint = a.key() != b.key().",
        (r"#\[account\s*\(\s*mut\s*\)\][\s\S]{0,200}#\[account\s*\(\s*mut\s*\)\]",),
        (r"constraint.*key\(\)\s*!=",),
    ),
    Rule(
        "missing-freeze-authority", "Missing Freeze Authority Check", "LOW", "token",
        "Mint has a freeze authority that can freeze user accounts.",
        "Check mint.freeze_authority.is_none() or warn the user.",
        (r"\bMint\b", r"mint\.key\s*\(\s*\)"),
        (r"freeze_authority",),
    ),
    Rule(
        "deprecated-anchor", "Deprecated Anchor Pattern", "LOW", "best-practices",
        "Old Anchor API or removed macros in use.",
        "Update to the current Anchor version; replace #[access_control] with constraints.",
        (r"#\[access_control\]", r"anchor_lang::solana_program\s*::\s*program"),
        (),
    ),
    Rule(
        "sysvar-account-check", "Sysvar Not Verified", "MEDIUM", "validation",
        "Sysvar is read from a raw AccountInfo without verifying the sysvar id.",
        "Use Sysvar<'info, T> or check the sysvar id manually.",
        (r"Clock::from_account_info", r"Rent::from_account_info", r"Sysvar::from_account_info"),
        (r"Sysvar<'info", r"Clock::get\s*\(\s*\)", r"Rent::get\s*\(\s*\)"),
    ),
)


_BY_ID: dict[str, Rule] = {r.id: r for r in _RULES}


@lru_cache(maxsize=None)
def _compiled(rule_id: str) -> tuple[tuple[re.Pattern, ...], tuple[re.Pattern, ...]]:
    rule = _BY_ID[rule_id]
    triggers = tuple(re.compile(p, re.MULTILINE) for p in rule.patterns)
    safes = tuple(re.compile(p, re.MULTILINE) for p in rule.safe_patterns)
    return triggers, safes


def all_rules() -> tuple[Rule, ...]:
    return _RULES


def get(rule_id: str) -> Rule | None:
    return _BY_ID.get(rule_id)


def scan_source(source: str) -> list[dict]:
    """Return one finding per rule whose trigger count exceeds safe-usage count."""
    if not source:
        return []

    findings: list[dict] = []
    for rule in _RULES:
        triggers, safes = _compiled(rule.id)
        trigger_n = sum(len(p.findall(source)) for p in triggers)
        if trigger_n == 0:
            continue
        safe_n = sum(len(p.findall(source)) for p in safes)
        if safe_n >= trigger_n:
            continue
        findings.append({
            "rule_id":   rule.id,
            "title":     rule.title,
            "severity":  rule.severity,
            "category":  rule.category,
            "description": rule.description,
            "fix":       rule.fix,
            "count":     trigger_n - safe_n,
            "chain":     "solana",
        })

    findings.sort(key=lambda f: ({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(f["severity"], 9), f["title"]))
    return findings
