"""Lazy-loaded exploitability classifier.

Loads the persisted artefact (a dict containing the fitted model,
per-class decision thresholds, and the feature column order) and uses
the tuned thresholds at predict time. Returns severity=None when the
model file is missing or the artefact is in the old (raw-model) format.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np

from .features import detectors_to_row, SEVERITY_CLASSES, feature_columns


DEFAULT_MODEL = Path(__file__).resolve().parent.parent.parent / "data" / "model.joblib"


@dataclass
class Prediction:
    severity: str | None
    confidence: float


class ExploitabilityPredictor:
    def __init__(self, model_path: Path | None = None) -> None:
        self._path = Path(model_path) if model_path else DEFAULT_MODEL
        self._model = None
        self._thresholds: list[float] = [0.5] * len(SEVERITY_CLASSES)
        self._artefact: dict | None = None

    def _ensure_loaded(self) -> bool:
        if self._model is not None:
            return True
        if not self._path.exists():
            return False
        loaded = joblib.load(self._path)
        if isinstance(loaded, dict) and "model" in loaded and "thresholds" in loaded:
            self._artefact = loaded
            self._model = loaded["model"]
            self._thresholds = [float(t) for t in loaded["thresholds"]]
        else:
            self._model = loaded
            self._artefact = None
            self._thresholds = [0.5] * len(SEVERITY_CLASSES)
        return True

    def predict(self, detectors: list[dict], contract_size: int, lines_of_code: int = 0) -> Prediction:
        if not self._ensure_loaded():
            return Prediction(None, 0.0)
        row = detectors_to_row(detectors, contract_size, lines_of_code)
        X = np.asarray([row], dtype=float)
        probs = self._model.predict_proba(X)[0]
        adjusted = probs / np.asarray(self._thresholds)
        idx = int(adjusted.argmax())
        return Prediction(
            severity=SEVERITY_CLASSES[idx],
            confidence=float(probs[idx]),
        )


predictor = ExploitabilityPredictor()
