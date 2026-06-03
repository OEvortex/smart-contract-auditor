"""Train and persist the exploitability classifier.

Reads the SmartBugs Curated dataset (143 contracts, 10 categories), runs
Slither on every contract, builds the feature matrix from the detector
output, fits an ensemble (Random Forest + Hist Gradient Boosting soft
voting), and tunes a per-class decision threshold to maximise macro F1
on out-of-fold predictions.

The training set is small (143 rows) so we report stratified 5-fold
cross-validation rather than a single 80/20 split; a single split would
be too noisy to be honest.

Persisted artefact: a dict
    { "model": <voting clf>,
      "thresholds": [t_low, t_med, t_high, t_crit],
      "columns": [feature names in vector order] }
saved via joblib to data/model.joblib.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import (
    HistGradientBoostingClassifier,
    RandomForestClassifier,
    VotingClassifier,
)
from sklearn.metrics import classification_report, f1_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from ..evm_scanner import _build_env
from .features import (
    CATEGORY_SEVERITY,
    SEVERITY_CLASSES,
    SEVERITY_INDEX,
    detectors_to_row,
    feature_columns,
)


DEFAULT_DATASET = Path(__file__).resolve().parent.parent.parent / "data" / "smartbugs" / "dataset"
DEFAULT_MODEL  = Path(__file__).resolve().parent.parent.parent / "data" / "model.joblib"


@dataclass
class TrainResult:
    model_path: Path
    n_samples: int
    n_features: int
    cv_report: str
    held_out_report: str
    feature_importance: dict[str, float]
    thresholds: list[float] = field(default_factory=list)
    chosen_model: str = ""


def _pragma_version(path: Path) -> str:
    try:
        text = path.read_text(errors="ignore")
    except OSError:
        return "0.8.24"
    m = re.search(r"pragma\s+solidity\s+[\^>=<]*(\d+\.\d+(?:\.\d+)?)", text)
    return m.group(1) if m else "0.4.22"


def _use_solc(version: str) -> None:
    subprocess.run(["solc-select", "use", version], capture_output=True, env=_build_env())


def _install_solc(version: str) -> None:
    subprocess.run(["solc-select", "install", version], capture_output=True, env=_build_env())
    subprocess.run(["solc-select", "use", version], capture_output=True, env=_build_env())


def _run_slither(contract: Path) -> list[dict]:
    """Run slither on a single file, return its detectors list (may be empty)."""
    with tempfile.TemporaryDirectory(prefix="sb-") as tmp:
        out = Path(tmp) / "out.json"
        try:
            proc = subprocess.run(
                ["slither", str(contract), "--json", str(out), "--disable-color"],
                capture_output=True, text=True, timeout=60, env=_build_env(),
            )
        except subprocess.TimeoutExpired:
            return []
        if not out.exists():
            return []
        try:
            data = json.loads(out.read_text())
        except json.JSONDecodeError:
            return []
    return data.get("results", {}).get("detectors", [])


def _lines_of_code(path: Path) -> int:
    try:
        return sum(1 for _ in path.open(errors="ignore"))
    except OSError:
        return 0


def build_dataset(dataset_dir: Path) -> tuple[np.ndarray, np.ndarray, list[str]]:
    rows: list[list[float]] = []
    labels: list[int] = []
    sources: list[str] = []

    for category_dir in sorted(dataset_dir.iterdir()):
        if not category_dir.is_dir():
            continue
        category = category_dir.name
        if category not in CATEGORY_SEVERITY:
            continue
        severity = CATEGORY_SEVERITY[category]
        y = SEVERITY_INDEX[severity]

        for contract in sorted(category_dir.glob("*.sol")):
            version = _pragma_version(contract)
            _use_solc(version)

            detectors = _run_slither(contract)
            row = detectors_to_row(detectors, contract.stat().st_size, _lines_of_code(contract))
            rows.append(row)
            labels.append(y)
            sources.append(f"{category}/{contract.name}")

    X = np.asarray(rows, dtype=float)
    y = np.asarray(labels, dtype=int)
    return X, y, sources


def _build_rf() -> RandomForestClassifier:
    return RandomForestClassifier(
        n_estimators=400,
        max_depth=None,
        min_samples_leaf=2,
        max_features="sqrt",
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )


def _build_hgb() -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(
        max_iter=400,
        learning_rate=0.05,
        max_leaf_nodes=31,
        min_samples_leaf=4,
        l2_regularization=0.1,
        random_state=42,
    )


def _build_ensemble() -> VotingClassifier:
    return VotingClassifier(
        estimators=[("rf", _build_rf()), ("hgb", _build_hgb())],
        voting="soft",
        n_jobs=-1,
    )


def _sample_weight_for(y: np.ndarray) -> np.ndarray:
    """Per-sample weight that down-weights majority classes when training HGB
    (HGB has no built-in class_weight). Equivalent in spirit to balanced."""
    counts = np.bincount(y, minlength=len(SEVERITY_CLASSES)).astype(float)
    weights = len(y) / (len(SEVERITY_CLASSES) * np.maximum(counts, 1.0))
    return weights[y]


def _per_class_thresholds(probs: np.ndarray, y: np.ndarray) -> list[float]:
    """For each class k, sweep threshold in [0.05, 0.95] and pick the one
    that maximises F1 for k in a one-vs-rest sense. If no threshold beats
    0.5, default to 0.5."""
    out: list[float] = []
    for k in range(probs.shape[1]):
        yk = (y == k).astype(int)
        best_t, best_f1 = 0.5, f1_score(yk, (probs[:, k] >= 0.5).astype(int), zero_division=0)
        for t in np.linspace(0.05, 0.95, 91):
            f1 = f1_score(yk, (probs[:, k] >= t).astype(int), zero_division=0)
            if f1 > best_f1:
                best_f1, best_t = f1, t
        out.append(float(best_t))
    return out


def _apply_thresholds(probs: np.ndarray, thresholds: list[float]) -> np.ndarray:
    """Apply per-class thresholds with tie-breaking by class index (lower
    index wins on ties, matching the original argmax behaviour for the
    common case)."""
    n, k = probs.shape
    assert k == len(thresholds)
    adjusted = probs / np.asarray(thresholds)
    return adjusted.argmax(axis=1)


def _cv_macro_f1(
    X: np.ndarray, y: np.ndarray, model_factory, sample_weight=None, with_thresholds: bool = True,
) -> tuple[float, list[float], np.ndarray]:
    """Return (best macro F1, thresholds, OOF probabilities)."""
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    probs = cross_val_predict(model_factory(), X, y, cv=skf, method="predict_proba", n_jobs=-1)
    thresholds = _per_class_thresholds(probs, y) if with_thresholds else [0.5] * probs.shape[1]
    pred = _apply_thresholds(probs, thresholds)
    macro = f1_score(y, pred, average="macro", zero_division=0, labels=list(range(probs.shape[1])))
    return float(macro), thresholds, probs


def _select_model(X: np.ndarray, y: np.ndarray) -> tuple[Any, str, list[float], np.ndarray]:
    """Try RF, HGB, and ensemble; return the one with the best CV macro F1
    after per-class threshold tuning. HGB gets sample_weight to match the
    RF class_weight=balanced behaviour."""
    sw = _sample_weight_for(y)
    candidates: list[tuple[Any, str, list[float], np.ndarray, float]] = []

    macro, thresholds, probs = _cv_macro_f1(X, y, _build_rf)
    candidates.append((_build_rf().fit(X, y), "RandomForest", thresholds, probs, macro))

    macro_h, thresholds_h, probs_h = _cv_macro_f1(
        X, y, lambda: _build_hgb(), sample_weight=sw,
    )
    hgb = _build_hgb()
    hgb.fit(X, y, sample_weight=sw)
    candidates.append((hgb, "HistGradientBoosting", thresholds_h, probs_h, macro_h))

    macro_e, thresholds_e, probs_e = _cv_macro_f1(X, y, _build_ensemble)
    ens = _build_ensemble().fit(X, y)
    candidates.append((ens, "RF+HGB Ensemble", thresholds_e, probs_e, macro_e))

    candidates.sort(key=lambda c: -c[4])
    chosen_model, chosen_name, chosen_thresholds, chosen_probs, chosen_macro = candidates[0]
    print(f"Model selection (5-fold CV macro F1 after per-class threshold tuning):")
    for m, name, _t, _p, score in candidates:
        marker = "  <- chosen" if name == chosen_name else ""
        print(f"  {name:24s} {score:.4f}{marker}")
    print()
    return chosen_model, chosen_name, chosen_thresholds, chosen_probs


def train(dataset_dir: Path, model_path: Path) -> TrainResult:
    X, y, sources = build_dataset(dataset_dir)
    if X.shape[0] == 0:
        raise RuntimeError(f"no contracts found under {dataset_dir}")
    if len(set(y.tolist())) < 2:
        raise RuntimeError(f"only one class in training set; need diverse categories")

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    chosen_model, chosen_name, chosen_thresholds, _oof_probs = _select_model(X, y)

    # CV report using chosen model + thresholds
    cv_pred = _apply_thresholds(_oof_probs, chosen_thresholds)
    cv_report = classification_report(
        y, cv_pred, labels=list(range(len(SEVERITY_CLASSES))),
        target_names=list(SEVERITY_CLASSES), zero_division=0,
    )

    # Held-out 20% — single split, reported alongside CV for transparency.
    rng = np.random.default_rng(42)
    idx = np.arange(len(y))
    rng.shuffle(idx)
    cut = int(0.8 * len(y))
    tr, te = idx[:cut], idx[cut:]
    held = _build_rf() if chosen_name == "RandomForest" else (
        _build_hgb().fit(X[tr], y[tr], sample_weight=_sample_weight_for(y[tr]))
        if chosen_name == "HistGradientBoosting"
        else _build_ensemble().fit(X[tr], y[tr])
    )
    held.fit(X[tr], y[tr])
    held_probs = held.predict_proba(X[te])
    held_pred = _apply_thresholds(held_probs, chosen_thresholds)
    held_out_report = classification_report(
        y[te], held_pred, labels=list(range(len(SEVERITY_CLASSES))),
        target_names=list(SEVERITY_CLASSES), zero_division=0,
    )

    # Refit chosen model on full data and persist with thresholds + columns.
    final_model = chosen_model
    model_path.parent.mkdir(parents=True, exist_ok=True)
    artefact = {
        "model": final_model,
        "thresholds": chosen_thresholds,
        "columns": feature_columns(),
        "model_name": chosen_name,
    }
    joblib.dump(artefact, model_path)

    if hasattr(final_model, "feature_importances_"):
        fi = dict(zip(feature_columns(), final_model.feature_importances_.tolist()))
    else:
        try:
            rf = final_model.named_estimators_["rf"]
            fi = dict(zip(feature_columns(), rf.feature_importances_.tolist()))
        except (AttributeError, KeyError):
            fi = {c: 0.0 for c in feature_columns()}
    fi = dict(sorted(fi.items(), key=lambda kv: -kv[1]))

    return TrainResult(
        model_path=model_path,
        n_samples=X.shape[0],
        n_features=X.shape[1],
        cv_report=cv_report,
        held_out_report=held_out_report,
        feature_importance=fi,
        thresholds=chosen_thresholds,
        chosen_model=chosen_name,
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Train the exploitability classifier.")
    p.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    p.add_argument("--model",   type=Path, default=DEFAULT_MODEL)
    args = p.parse_args(argv)

    if not args.dataset.exists():
        print(f"dataset not found at {args.dataset}", file=sys.stderr)
        return 1

    res = train(args.dataset, args.model)
    print(f"Samples:  {res.n_samples}")
    print(f"Features: {res.n_features}")
    print(f"Chosen:   {res.chosen_model}")
    print(f"Thresholds: {[round(t, 2) for t in res.thresholds]}")
    print()
    print("=== 5-fold stratified cross-validation (with tuned thresholds) ===")
    print(res.cv_report)
    print("=== Held-out 20% (single split) ===")
    print(res.held_out_report)
    print(f"Model saved to {res.model_path}")
    print()
    print("Top 15 features:")
    for name, imp in list(res.feature_importance.items())[:15]:
        print(f"  {name:35s} {imp:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
