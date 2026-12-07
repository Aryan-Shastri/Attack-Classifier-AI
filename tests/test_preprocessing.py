"""Tests for src.preprocessing."""

import numpy as np
import pandas as pd
import pytest

from src.config import PREPROCESSING_CONFIG_PATH
from src.exceptions import ValidationError
from src.model_loader import load_json_config
from src.preprocessing import preprocess_features


def test_preprocess_extended_and_baseline() -> None:
    cfg = load_json_config(PREPROCESSING_CONFIG_PATH)
    df = pd.DataFrame(
        [
            {
                "hour": 9,
                "day_of_week": 3,
                "is_weekend": 0,
                "request_count_so_far": 1,
                "time_gap_seconds": np.nan,
                "has_secondary_ip": 0,
                "payload_length": 10,
                "payload_entropy": 2.5,
                "has_payload": 1,
                "user_agent_length": 11,
                "has_user_agent": 1,
            }
        ]
    )

    X_ext = preprocess_features(
        df,
        feature_names=cfg["extended_features"],
        log_features=cfg["extended_log_features"],
        median_time_gap=cfg["median_time_gap"],
    )
    assert list(X_ext.columns) == cfg["extended_features"]
    assert int(X_ext.loc[0, "time_gap_missing"]) == 1
    assert np.isclose(X_ext.loc[0, "request_count_so_far"], np.log1p(1))

    X_base = preprocess_features(
        df,
        feature_names=cfg["behavioral_features"],
        log_features=cfg["behavioral_log_features"],
        median_time_gap=cfg["median_time_gap"],
    )
    assert list(X_base.columns) == cfg["behavioral_features"]


def test_negative_log_feature_raises() -> None:
    cfg = load_json_config(PREPROCESSING_CONFIG_PATH)
    df = pd.DataFrame(
        [
            {
                "hour": 9,
                "day_of_week": 3,
                "is_weekend": 0,
                "request_count_so_far": -1,
                "time_gap_seconds": 0.0,
                "has_secondary_ip": 0,
            }
        ]
    )
    with pytest.raises(ValidationError):
        preprocess_features(
            df,
            feature_names=cfg["behavioral_features"],
            log_features=cfg["behavioral_log_features"],
        )
