"""Feature-vector and predictor tests (no real model required)."""

import numpy as np

from chainaudit.ml.features import (
    CATEGORY_SEVERITY,
    SEVERITY_CLASSES,
    detectors_to_row,
    feature_columns,
)
from chainaudit.ml.predictor import Prediction, predictor


def test_feature_vector_length_is_stable():
    cols = feature_columns()
    detectors = [{"check": "reentrancy-eth", "impact": "High", "confidence": "High"}]
    row = detectors_to_row(detectors, contract_size=1024)
    assert len(row) == len(cols)
    assert isinstance(row, list)
    assert all(isinstance(x, (int, float)) for x in row)


def test_predict_without_model_returns_none_severity(monkeypatch, tmp_path):
    # Point predictor at a non-existent model file.
    from chainaudit.ml import predictor as pred_mod
    p = pred_mod.ExploitabilityPredictor(model_path=tmp_path / "missing.joblib")
    out = p.predict(detectors=[], contract_size=0)
    assert isinstance(out, Prediction)
    assert out.severity is None
    assert out.confidence == 0.0


def test_severity_classes_complete():
    assert set(SEVERITY_CLASSES) == {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert set(CATEGORY_SEVERITY.values()).issubset(set(SEVERITY_CLASSES))
