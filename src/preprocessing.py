"""Training-compatible feature preprocessing extracted from Practical 10."""

from __future__ import annotations

import numpy as np
import pandas as pd

from src.exceptions import ValidationError


def preprocess_features(
    input_df: pd.DataFrame,
    feature_names: list[str],
    log_features: list[str],
    median_time_gap: float = 0.0,
) -> pd.DataFrame:
    """Transform engineered features into model-ready numeric matrix (Notebook 10 exact logic)."""
    processed = input_df.copy()

    if "time_gap_seconds" not in processed.columns:
        raise ValidationError("Missing required column 'time_gap_seconds' for preprocessing.")

    processed["time_gap_seconds"] = pd.to_numeric(
        processed["time_gap_seconds"],
        errors="raise",
    )
    processed["time_gap_missing"] = processed["time_gap_seconds"].isna().astype(int)
    processed["time_gap_seconds"] = processed["time_gap_seconds"].fillna(median_time_gap)

    missing_cols = [col for col in feature_names if col not in processed.columns]
    if missing_cols:
        raise ValidationError(
            f"Missing required feature columns: {', '.join(missing_cols)}."
        )

    processed = processed[feature_names].copy()

    for column in feature_names:
        processed[column] = pd.to_numeric(processed[column], errors="raise")

    for column in log_features:
        if column not in processed.columns:
            continue
        if not processed[column].ge(0).all():
            raise ValidationError(
                f"Feature '{column}' contains negative values prior to log1p transformation."
            )
        processed[column] = np.log1p(processed[column])

    if processed.isna().sum().sum() != 0:
        raise ValidationError("Preprocessed feature matrix contains missing values.")

    if not np.isfinite(processed.to_numpy(dtype=float)).all():
        raise ValidationError("Preprocessed feature matrix contains non-finite values.")

    return processed
