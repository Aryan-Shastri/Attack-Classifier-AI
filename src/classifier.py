"""Model inference, probability extraction, and indicative triage indicators."""

from __future__ import annotations

import numpy as np
import pandas as pd

from src.config import (
    CATEGORY_DISPLAY_NAMES,
    DEFAULT_CONFIDENCE_THRESHOLD,
    DEFAULT_REVIEW_PRIORITIES,
)
from src.exceptions import InferenceError
from src.model_loader import LoadedModelBundle
from src.preprocessing import preprocess_features


def predict_attacks(
    engineered_df: pd.DataFrame,
    bundle: LoadedModelBundle,
    confidence_threshold: float = DEFAULT_CONFIDENCE_THRESHOLD,
) -> pd.DataFrame:
    """Run validated inference on engineered log features using a loaded model bundle."""
    if engineered_df.empty:
        raise InferenceError("Cannot run prediction on an empty dataset.")

    X = preprocess_features(
        engineered_df,
        feature_names=bundle.feature_names,
        log_features=bundle.log_features,
        median_time_gap=bundle.median_time_gap,
    )

    model = bundle.model
    expected_n = getattr(model, "n_features_in_", len(bundle.feature_names))
    if X.shape[1] != expected_n:
        raise InferenceError(
            f"Feature count mismatch: got {X.shape[1]}, expected {expected_n}."
        )

    if hasattr(model, "feature_names_in_") and list(X.columns) != list(model.feature_names_in_):
        raise InferenceError("Feature names or order mismatch against model.feature_names_in_.")

    if not np.isfinite(X.to_numpy(dtype=float)).all():
        raise InferenceError("Non-finite values detected in feature matrix.")

    predictions = model.predict(X)
    has_proba = hasattr(model, "predict_proba")
    probabilities = model.predict_proba(X) if has_proba else None

    results = engineered_df[["record_id", "timestamp", "ip_address"]].copy()
    results["predicted_label_encoded"] = predictions.astype(int)
    results["predicted_label"] = [
        bundle.reverse_label_mapping[int(label)] for label in predictions
    ]
    results["display_category"] = results["predicted_label"].map(
        lambda lbl: CATEGORY_DISPLAY_NAMES.get(lbl, lbl)
    )

    if probabilities is not None:
        results["prediction_probability"] = probabilities.max(axis=1).astype(float)
        # Store per-class probability columns for event inspection
        for col_idx, class_id in enumerate(model.classes_):
            class_name = bundle.reverse_label_mapping[int(class_id)]
            results[f"prob_{class_name}"] = probabilities[:, col_idx].astype(float)
    else:
        results["prediction_probability"] = np.nan

    results["needs_review"] = (
        results["prediction_probability"].lt(confidence_threshold).fillna(True)
    )
    results["review_priority"] = results["predicted_label"].map(
        lambda lbl: DEFAULT_REVIEW_PRIORITIES.get(lbl, "Unclassified — Context Needed")
    )

    return results
