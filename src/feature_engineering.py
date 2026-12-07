"""Automated feature engineering extracted from Practical 5 and Practical 10."""

from __future__ import annotations

import math
from collections import Counter
from typing import Any
from urllib.parse import unquote

import numpy as np
import pandas as pd


def extract_payload_text(value: Any) -> str:
    """Recursively flatten nested list/dict/scalar payload fields into text (Notebook 10 exact logic)."""
    if value is None or value is pd.NA:
        return ""
    if isinstance(value, list):
        return " ".join(extract_payload_text(item) for item in value)
    if isinstance(value, dict):
        return " ".join(
            extract_payload_text(key) + " " + extract_payload_text(val)
            for key, val in value.items()
        )
    if pd.isna(value):
        return ""
    return str(value)


def calculate_payload_entropy(text: str) -> float:
    """Calculate Shannon entropy of payload text in bits per character (Notebook 10 exact logic)."""
    if not text:
        return 0.0
    frequencies = Counter(text)
    length = len(text)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in frequencies.values()
    )


def extract_combined_payload(df: pd.DataFrame) -> pd.Series:
    """Extract and URL-decode combined payload text from field_0 and field_1."""
    return (
        df["field_0"].map(extract_payload_text)
        + " "
        + df["field_1"].map(extract_payload_text)
    ).str.strip().map(unquote)


def automated_feature_engineering(data: pd.DataFrame, start_id: int = 0) -> pd.DataFrame:
    """Compute temporal, behavioral, and payload features (Notebook 10 exact logic)."""
    df = data.copy().reset_index(drop=True)

    # Record identification
    df["record_id"] = np.arange(start_id, start_id + len(df))

    # Timestamp conversion
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

    # Timestamp-based features
    df["hour"] = df["timestamp"].dt.hour
    df["day_of_week"] = df["timestamp"].dt.day_of_week
    df["is_weekend"] = (
        df["day_of_week"]
        .ge(5)
        .where(df["timestamp"].notna())
        .astype("Int64")
    )

    # Valid events
    valid_events = (
        df["valid_ip"].astype(str).str.lower().eq("true")
        & df["timestamp"].notna()
    )

    ordered_events = df.loc[valid_events].sort_values(["timestamp", "record_id"])

    # Cumulative request count
    df["request_count_so_far"] = (
        ordered_events
        .groupby("ip_address")
        .cumcount()
        .add(1)
        .reindex(df.index)
        .astype("Int64")
    )

    # Time gap between consecutive requests
    df["time_gap_seconds"] = (
        ordered_events
        .groupby("ip_address")["timestamp"]
        .diff()
        .dt.total_seconds()
        .reindex(df.index)
    )

    # Payload extraction and decoding
    payload = extract_combined_payload(df)

    # Payload features
    df["payload_length"] = payload.str.len()
    df["has_payload"] = payload.ne("").astype(int)
    df["payload_entropy"] = payload.map(calculate_payload_entropy)

    # User-agent features
    user_agent = df["user_agent"].fillna("").astype(str)
    df["user_agent_length"] = user_agent.str.len()
    df["has_user_agent"] = user_agent.ne("").astype(int)

    # Secondary IP presence
    df["has_secondary_ip"] = (
        df["secondary_ip"].fillna("").astype(str).ne("").astype(int)
    )

    return df
