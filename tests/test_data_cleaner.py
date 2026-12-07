"""Tests for src.data_cleaner."""

import pandas as pd

from src.config import LOG_COLUMNS
from src.data_cleaner import clean_logs, validate_ip


def test_validate_ip() -> None:
    assert validate_ip("198.51.100.10") is True
    assert validate_ip("2001:db8::1") is True
    assert validate_ip("999.999.999.999") is False
    assert validate_ip(None) is False


def test_clean_logs_flags_invalid_and_duplicates() -> None:
    rows = [
        [None, None, "2026-01-15 09:00:01", "198.51.100.10", "80", "Mozilla/5.0", "EN", None],
        [None, None, "2026-01-15 09:00:01", "198.51.100.10", "80", "Mozilla/5.0", "EN", None],
        [None, None, "not-a-timestamp", "bad-ip", "99999", "", None, None],
    ]
    df = pd.DataFrame(rows, columns=LOG_COLUMNS, dtype=object)
    cleaned = clean_logs(df)

    assert len(cleaned) == 3
    assert bool(cleaned.loc[0, "valid_ip"]) is True
    assert bool(cleaned.loc[1, "is_duplicate"]) is True
    assert bool(cleaned.loc[2, "valid_ip"]) is False
    assert pd.isna(cleaned.loc[2, "timestamp"])
    assert bool(cleaned.loc[2, "valid_port"]) is False
    assert cleaned.loc[0, "language"] == "en"
