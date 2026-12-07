"""Tests for model loading and classification inference."""

import pandas as pd

from src.classifier import predict_attacks
from src.config import LOG_COLUMNS, MODEL_REGISTRY
from src.data_cleaner import clean_logs
from src.feature_engineering import automated_feature_engineering
from src.model_loader import load_model_bundle


def _sample_engineered() -> pd.DataFrame:
    rows = [
        [
            "../../etc/passwd",
            None,
            "2026-01-15 09:00:01",
            "198.51.100.10",
            "80",
            "curl/8.4.0",
            "en",
            None,
        ],
        [
            None,
            None,
            "2026-01-15 09:00:05",
            "198.51.100.10",
            "80",
            "Mozilla/5.0",
            "en",
            "198.51.100.10",
        ],
    ]
    cleaned = clean_logs(pd.DataFrame(rows, columns=LOG_COLUMNS, dtype=object))
    return automated_feature_engineering(cleaned, start_id=0)


def test_all_allowlisted_models_predict() -> None:
    eng = _sample_engineered()
    for key in MODEL_REGISTRY:
        bundle = load_model_bundle(key)
        preds = predict_attacks(eng, bundle=bundle, confidence_threshold=0.60)
        assert len(preds) == 2
        assert preds["prediction_probability"].between(0.0, 1.0).all()
        assert preds["predicted_label"].isin(bundle.label_mapping.keys()).all()


def test_low_confidence_flag_does_not_overwrite_prediction() -> None:
    eng = _sample_engineered()
    bundle = load_model_bundle("random_forest_extended")
    preds_strict = predict_attacks(eng, bundle=bundle, confidence_threshold=0.9999)
    preds_lenient = predict_attacks(eng, bundle=bundle, confidence_threshold=0.01)

    assert preds_strict["predicted_label"].equals(preds_lenient["predicted_label"])
    assert preds_strict["needs_review"].all()
    assert not preds_lenient["needs_review"].any()
