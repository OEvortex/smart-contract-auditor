"""Slither wrapper. Returns a list of normalised findings.

This module owns the subprocess boundary. It does not mutate global state
(os.chdir, sys.path) and writes its JSON output into a caller-provided
tempfile so concurrent scans cannot collide.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import evm_rules


_IMPACT_RANK = {"High": 3, "Medium": 2, "Low": 1, "Informational": 0, "Optimization": 0}


def _build_env() -> dict:
    """Subprocess env that puts solc + slither on PATH.

    If they're already on PATH (production deploy), return as-is. If not,
    locate them through pip's site-packages record. This handles venvs
    where the bin/ dir is not on the inherited PATH.
    """
    env = os.environ.copy()
    if shutil.which("slither") and shutil.which("solc"):
        return env
    # Use slither's install location to find the venv bin.
    # slither lives at <venv>/lib/pythonX.Y/site-packages/slither/__init__.py
    # so the venv root is 4 levels up.
    try:
        import slither
        import pathlib
        pkg_path = pathlib.Path(slither.__file__).resolve()
        for ancestor in pkg_path.parents:
            candidate = ancestor / "bin"
            if (candidate / "slither").exists() and (candidate / "solc").exists():
                env["PATH"] = str(candidate) + os.pathsep + env.get("PATH", "")
                break
            if ancestor == ancestor.parent:
                break
    except ImportError:
        pass
    return env


_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+[\^>=<]*(\d+\.\d+(?:\.\d+)?)")
_INSTALLED: list[tuple[int, int, int]] | None = None


def _installed_solc() -> list[tuple[int, int, int]]:
    """Return sorted list of (major, minor, patch) for installed solc versions."""
    global _INSTALLED
    if _INSTALLED is not None:
        return _INSTALLED
    try:
        r = subprocess.run(
            ["solc-select", "versions"],
            capture_output=True, text=True, timeout=10, env=_build_env(),
        )
        out = (r.stdout or r.stderr or "")
    except Exception:
        _INSTALLED = []
        return _INSTALLED

    vers: list[tuple[int, int, int]] = []
    for tok in out.replace(",", " ").split():
        m = re.match(r"(\d+)\.(\d+)\.(\d+)", tok)
        if m:
            vers.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
    _INSTALLED = sorted(set(vers))
    return _INSTALLED


def _pragma_version(path: Path) -> str | None:
    """Read pragma solidity from a .sol file and return a matching installed version."""
    try:
        text = path.read_text(errors="ignore")
    except OSError:
        return None
    m = _PRAGMA_RE.search(text)
    if not m:
        return None
    req = m.group(1)
    parts = req.split(".")
    if len(parts) < 2:
        return None
    major, minor = int(parts[0]), int(parts[1])
    patch = int(parts[2]) if len(parts) > 2 else None

    installed = _installed_solc()
    if not installed:
        return None

    # Match by (major, minor) then closest patch; if none, by major only.
    candidates = [v for v in installed if v[0] == major and v[1] == minor]
    if not candidates:
        candidates = [v for v in installed if v[0] == major]

    if not candidates:
        return None

    # If we have a patch target, find the nearest.
    if patch is not None:
        best = min(candidates, key=lambda v: abs(v[2] - patch))
    else:
        best = candidates[-1]  # latest patch of matching minor
    return f"{best[0]}.{best[1]}.{best[2]}"


def _solc_env(target: Path) -> dict:
    """Build a subprocess env with SOLC_VERSION set to match the contract's pragma.

    Sets ``SOLC_VERSION`` so solc-select uses the correct compiler for this
    contract without touching the global ``solc-select use`` state.
    If the pragma cannot be read, the target is a directory, or no suitable
    version is installed, uses the globally configured version.
    """
    env = _build_env()
    if target.is_file() and target.suffix == ".sol":
        ver = _pragma_version(target)
        if ver:
            env["SOLC_VERSION"] = ver
    return env


def _run_slither(target: Path, out_json: Path) -> tuple[bool, str]:
    """Run slither and return (ok, stderr). ok=True iff JSON was produced."""
    out_json.parent.mkdir(parents=True, exist_ok=True)
    if out_json.exists():
        out_json.unlink()
    env = _solc_env(target)
    try:
        proc = subprocess.run(
            ["slither", str(target), "--json", str(out_json), "--disable-color"],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return False, "slither timed out"
    except FileNotFoundError:
        return False, "slither not installed"

    if not out_json.exists():
        err = (proc.stderr or proc.stdout or "no output").strip()[:400]
        # If the error looks like a version mismatch and we set SOLC_VERSION,
        # retry once without it.
        if "SOLC_VERSION" in env and ("version" in err.lower() or "pragma" in err.lower()
                                       or "unrecognised" in err.lower()):
            env.pop("SOLC_VERSION", None)
            try:
                retry = subprocess.run(
                    ["slither", str(target), "--json", str(out_json), "--disable-color"],
                    capture_output=True, text=True, timeout=120, env=env,
                )
                if not out_json.exists():
                    err = (retry.stderr or retry.stdout or err).strip()[:400]
            except (subprocess.TimeoutExpired, FileNotFoundError):
                pass
        return False, err

    try:
        data = json.loads(out_json.read_text())
    except json.JSONDecodeError as e:
        return False, f"invalid slither JSON: {e}"

    detectors = data.get("results", {}).get("detectors", [])
    if not detectors:
        return False, "no detectors returned"
    return True, ""


def scan(target: Path) -> list[dict]:
    """Return a list of normalised findings for a single .sol file or directory."""
    target = target.resolve()
    if not target.exists():
        return []

    with tempfile.TemporaryDirectory(prefix="chainaudit-slither-") as tmp:
        out_json = Path(tmp) / "out.json"
        ok, err = _run_slither(target, out_json)
        if not ok:
            return [{"_error": err}]

        try:
            data = json.loads(out_json.read_text())
        except json.JSONDecodeError:
            return [{"_error": "invalid slither JSON"}]

    return _normalise(data.get("results", {}).get("detectors", []))


def _normalise(detectors: list[dict]) -> list[dict]:
    """Collapse multiple instances of the same rule into one finding row."""
    by_rule: dict[str, dict] = {}
    for d in detectors:
        check = (d.get("check") or "").lower().strip()
        if not check:
            continue
        rule = evm_rules.from_slither(check)
        if rule is None:
            continue

        impact = d.get("impact", "Low")
        confidence = d.get("confidence", "Medium")
        impact_rank = _IMPACT_RANK.get(impact, 0)
        key = rule.id

        if key not in by_rule:
            by_rule[key] = {
                "rule_id":   rule.id,
                "title":     rule.title,
                "severity":  rule.severity,
                "check":     check,
                "impact":    impact,
                "confidence": confidence,
                "count":     1,
                "cvss":      evm_rules.cvss_base(rule),
                "description": rule.description,
                "fix":       rule.fix,
                "elements":  [],
            }

        e = by_rule[key]
        e["count"] += 1
        if impact_rank > _IMPACT_RANK.get(e["impact"], 0):
            e["impact"] = impact
        e["elements"].extend(_element_refs(d.get("elements", [])))

    out = list(by_rule.values())
    out.sort(key=lambda f: (evm_rules.SEVERITY_RANK.get(f["severity"], 99), f["title"]))
    return out


def _element_refs(elements: list[dict]) -> list[dict]:
    refs = []
    for el in elements:
        sm = el.get("source_mapping") or {}
        for line in (sm.get("lines") or [])[:1]:
            refs.append({"file": sm.get("filename_relative") or sm.get("filename") or "",
                         "line": int(line)})
            break
    return refs[:5]
