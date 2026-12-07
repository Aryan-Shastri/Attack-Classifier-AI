"""Tests for src.feature_engineering."""

import pandas as pd

from src.config import LOG_COLUMNS
from src.data_cleaner import clean_logs
from src.feature_engineering import (
    automated_feature_engineering,
    calculate_payload_entropy,
    extract_payload_text,
)


def test_extract_payload_and_entropy() -> None:
    assert extract_payload_text(None) == ""
    assert extract_payload_text(["ls", {"k": "v"}]) == "ls k v"
    assert calculate_payload_entropy("") == 0.0
    assert calculate_payload_entropy("aaaa") == 0.0
    assert round(calculate_payload_entropy("abcd"), 4) == 2.0


def test_chronological_behavioral_features() -> None:
    # Intentionally out-of-order timestamps for same IP
    rows = [
        [None, None, "2026-01-15 09:00:10", "198.51.100.10", "80", "Mozilla/5.0", "en", None],
        [None, None, "2026-01-15 09:00:00", "198.51.100.10", "80", "Mozilla/5.0", "en", None],
    ]
    cleaned = clean_logs(pd.DataFrame(rows, columns=LOG_COLUMNS, dtype=object))
    eng = automated_feature_engineering(cleaned, start_id=0)

    # Row 1 (09:00:00) is first chronologically -> request_count_so_far=1, time_gap_seconds=NaN
    assert int(eng.loc[1, "request_count_so_far"]) == 1
    assert pd.isna(eng.loc[1, "time_gap_seconds"])

    # Row 0 (09:00:10) is second -> request_count_so_far=2, time_gap_seconds=10.0
    assert int(eng.loc[0, "request_count_so_far"]) == 2
    assert float(eng.loc[0, "time_gap_seconds"]) == 10.0
