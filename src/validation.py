"""Input, schema, and model-readiness validation helpers."""

from __future__ import annotations

from dataclasses import dataclass, field

import pandas as pd


@dataclass
class ValidationSummary:
    """Structured summary of input parsing and cleaning validation."""

    filename: str
    detected_format: str
    file_size_bytes: int
    total_input_records: int
    parsed_records: int
    rejected_parse_records: int
    invalid_timestamp_records: int
    invalid_ip_records: int
    invalid_port_records: int
    duplicate_records: int
    classifiable_records: int
    rejected_total_records: int
    truncated_at_limit: bool = False
    warnings: list[str] = field(default_factory=list)


def build_validation_summary(
    filename: str,
    detected_format: str,
    file_size_bytes: int,
    total_input_records: int,
    parsed_records: int,
    rejected_parse_records: int,
    cleaned_df: pd.DataFrame,
    classifiable_count: int,
    truncated_at_limit: bool,
    parse_reasons: list[str],
) -> ValidationSummary:
    """Create a complete validation summary from parse and clean stages."""
    invalid_ts = int(cleaned_df["timestamp"].isna().sum()) if not cleaned_df.empty else 0
    invalid_ip = int((~cleaned_df["valid_ip"]).sum()) if not cleaned_df.empty else 0
    invalid_port = int((~cleaned_df["valid_port"]).sum()) if not cleaned_df.empty else 0
    duplicates = int(cleaned_df["is_duplicate"].sum()) if not cleaned_df.empty else 0
    unclassifiable = parsed_records - classifiable_count

    warnings = list(parse_reasons)
    if truncated_at_limit:
        warnings.append("Input exceeded the configured maximum record limit and was truncated.")
    if unclassifiable > 0:
        warnings.append(
            f"{unclassifiable} parsed record(s) lacked a valid IP address or timestamp and could not be classified."
        )

    return ValidationSummary(
        filename=filename,
        detected_format=detected_format,
        file_size_bytes=file_size_bytes,
        total_input_records=total_input_records,
        parsed_records=parsed_records,
        rejected_parse_records=rejected_parse_records,
        invalid_timestamp_records=invalid_ts,
        invalid_ip_records=invalid_ip,
        invalid_port_records=invalid_port,
        duplicate_records=duplicates,
        classifiable_records=classifiable_count,
        rejected_total_records=rejected_parse_records + unclassifiable,
        truncated_at_limit=truncated_at_limit,
        warnings=warnings,
    )
