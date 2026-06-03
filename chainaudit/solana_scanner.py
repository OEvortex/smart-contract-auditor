"""Solana / Rust pattern scanner.

Loads every .rs file under the target path, runs the regex rules from
solana_rules, and returns a unified list of findings. Does not shell out
to cargo-audit or cargo-geiger (those are not required for the core
scanner and add a heavy Rust toolchain dependency).
"""

from __future__ import annotations

from pathlib import Path

from . import solana_rules


_RS_SUFFIX = ".rs"
_SKIP_DIRS = ("target", "node_modules", ".git")


def _is_skipped(path: Path) -> bool:
    return any(part in _SKIP_DIRS for part in path.parts)


def _iter_rs(target: Path) -> list[Path]:
    if target.is_file() and target.suffix == _RS_SUFFIX:
        return [target]
    if target.is_dir():
        return [p for p in target.rglob(f"*{_RS_SUFFIX}") if not _is_skipped(p)]
    return []


def scan(target: Path) -> list[dict]:
    target = target.resolve()
    findings: list[dict] = []
    for path in _iter_rs(target):
        try:
            src = path.read_text(errors="ignore")
        except OSError:
            continue
        for f in solana_rules.scan_source(src):
            f = dict(f)
            f["file"] = str(path)
            findings.append(f)
    return findings
