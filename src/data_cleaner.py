"""Data cleaning and IP/port validation extracted from Practical 10."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

import pandas as pd


def validate_ip(value: Any) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address (Notebook 10 exact logic)."""
    if pd.isna(value):
        return False
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def _safe_json_key(value: Any) -> str:
    """Serialize field_0/field_1 deterministically for duplicate detection."""
    try:
        return json.dumps(value, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError):
        return json.dumps(str(value), sort_keys=True)


def clean_logs(data: pd.DataFrame) -> pd.DataFrame:
    """Clean parsed log records, validate IPs/ports, and mark duplicates (Notebook 10 logic)."""
    cleaned = data.copy()

    # Identify duplicate raw records
    duplicate_keys = cleaned.copy()
    for column in ["field_0", "field_1"]:
        duplicate_keys[column] = duplicate_keys[column].map(_safe_json_key)

    duplicate_mask = duplicate_keys.duplicated()

    # Convert timestamps
    cleaned["timestamp"] = pd.to_datetime(
        cleaned["timestamp"],
        errors="coerce",
    )

    # Normalize text fields
    text_columns = [
        "ip_address",
        "user_agent",
        "language",
        "secondary_ip",
    ]
    for column in text_columns:
        cleaned[column] = (
            cleaned[column]
            .astype("string")
            .str.strip()
            .replace("", pd.NA)
        )

    cleaned["language"] = cleaned["language"].str.lower()

    # Validate primary IP addresses
    cleaned["valid_ip"] = cleaned["ip_address"].map(validate_ip)

    # Validate port numbers
    ports = pd.to_numeric(cleaned["possible_port"], errors="coerce")
    valid_ports = (ports.between(1, 65535) & ports.mod(1).eq(0)).fillna(False)

    cleaned["valid_port"] = valid_ports
    cleaned["possible_port"] = ports.where(valid_ports).astype("Int64")

    # Validate secondary IP addresses
    cleaned["valid_secondary_ip"] = (
        cleaned["secondary_ip"]
        .map(validate_ip)
        .astype("boolean")
        .where(cleaned["secondary_ip"].notna())
    )

    # Preserve duplicate information
    cleaned["is_duplicate"] = duplicate_mask

    return cleaned
