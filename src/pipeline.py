"""End-to-end automated log processing and attack classification pipeline."""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

from src.classifier import predict_attacks
from src.config import (
    DEFAULT_CONFIDENCE_THRESHOLD,
    DEFAULT_MAX_RECORDS,
    DEFAULT_MODEL_KEY,
    MAX_UPLOAD_BYTES,
)
from src.data_cleaner import clean_logs
from src.exceptions import ValidationError
from src.feature_engineering import (
    automated_feature_engineering,
    extract_combined_payload,
)
from src.log_parser import parse_raw_logs, parse_uploaded_bytes
from src.model_loader import LoadedModelBundle, load_model_bundle
from src.security import sanitize_filename
from src.validation import ValidationSummary, build_validation_summary


@dataclass
class AnalysisResult:
    """Complete output of an on-demand batch log analysis run."""

    analysis_id: str
    analysis_timestamp_utc: str
    model_key: str
    model_display_name: str
    confidence_threshold: float
    events_df: pd.DataFrame
    validation: ValidationSummary
    timings: dict[str, float]
    throughput_rps: float
    prob_columns: list[str]
    feature_names: list[str]


def run_analysis_pipeline(
    raw_bytes: bytes,
    filename: str,
    model_key: str = DEFAULT_MODEL_KEY,
    confidence_threshold: float = DEFAULT_CONFIDENCE_THRESHOLD,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    max_records: int = DEFAULT_MAX_RECORDS,
    bundle: LoadedModelBundle | None = None,
    progress_callback: Callable[[int, str], None] | None = None,
) -> AnalysisResult:
    """Execute the full validated pipeline on uploaded log bytes."""
    total_start = time.perf_counter()
    safe_name = sanitize_filename(filename)

    def _progress(pct: int, msg: str) -> None:
        if progress_callback is not None:
            progress_callback(pct, msg)

    _progress(10, "Validating and parsing log records...")
    t0 = time.perf_counter()
    parse_res = parse_uploaded_bytes(
        raw_bytes,
        filename=safe_name,
        max_upload_bytes=max_upload_bytes,
        max_records=max_records,
    )
    parsing_seconds = time.perf_counter() - t0

    _progress(30, "Cleaning records and validating IPs/timestamps...")
    t0 = time.perf_counter()
    cleaned_df = clean_logs(parse_res.df)
    cleaning_seconds = time.perf_counter() - t0

    # Separate classifiable events (valid IP and valid timestamp) from invalid ones
    valid_mask = cleaned_df["valid_ip"].fillna(False) & cleaned_df["timestamp"].notna()
    classifiable_df = cleaned_df.loc[valid_mask].copy().reset_index(drop=True)

    if classifiable_df.empty:
        raise ValidationError(
            "No records with both a valid IP address and a valid timestamp were found. "
            "Check your input file schema and timestamp format."
        )

    _progress(55, "Extracting temporal, behavioral, and payload features...")
    t0 = time.perf_counter()
    engineered_df = automated_feature_engineering(classifiable_df, start_id=0)
    payload_series = extract_combined_payload(classifiable_df)
    feature_seconds = time.perf_counter() - t0

    _progress(75, "Loading trusted model and running classification...")
    if bundle is None:
        bundle = load_model_bundle(model_key)

    t0 = time.perf_counter()
    predictions_df = predict_attacks(
        engineered_df,
        bundle=bundle,
        confidence_threshold=confidence_threshold,
    )
    inference_seconds = time.perf_counter() - t0

    _progress(90, "Assembling investigation dataset...")
    # Merge engineered features & context fields for dashboard & investigation
    context_cols = [
        "hour",
        "day_of_week",
        "is_weekend",
        "request_count_so_far",
        "time_gap_seconds",
        "has_secondary_ip",
        "payload_length",
        "payload_entropy",
        "has_payload",
        "user_agent",
        "user_agent_length",
        "has_user_agent",
        "possible_port",
        "language",
        "secondary_ip",
        "is_duplicate",
    ]
    events_df = predictions_df.copy()
    for col in context_cols:
        if col in engineered_df.columns:
            events_df[col] = engineered_df[col].values

    events_df["time_gap_missing"] = events_df["time_gap_seconds"].isna().astype(int)
    events_df["raw_payload"] = payload_series.values
    events_df["payload_preview"] = payload_series.map(
        lambda s: (s[:160] + "...") if len(s) > 160 else s
    ).values

    total_seconds = time.perf_counter() - total_start
    throughput_rps = len(events_df) / total_seconds if total_seconds > 0 else 0.0

    validation = build_validation_summary(
        filename=safe_name,
        detected_format=parse_res.detected_format,
        file_size_bytes=len(raw_bytes),
        total_input_records=parse_res.total_lines_or_rows,
        parsed_records=parse_res.parsed_count,
        rejected_parse_records=parse_res.rejected_count,
        cleaned_df=cleaned_df,
        classifiable_count=len(events_df),
        truncated_at_limit=parse_res.truncated_at_limit,
        parse_reasons=parse_res.rejection_reasons,
    )

    prob_cols = [c for c in predictions_df.columns if c.startswith("prob_")]

    _progress(100, "Analysis complete.")
    return AnalysisResult(
        analysis_id=str(uuid.uuid4())[:12].upper(),
        analysis_timestamp_utc=datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        model_key=bundle.model_key,
        model_display_name=bundle.display_name,
        confidence_threshold=confidence_threshold,
        events_df=events_df,
        validation=validation,
        timings={
            "parsing_seconds": round(parsing_seconds, 4),
            "cleaning_seconds": round(cleaning_seconds, 4),
            "feature_engineering_seconds": round(feature_seconds, 4),
            "inference_seconds": round(inference_seconds, 4),
            "total_seconds": round(total_seconds, 4),
        },
        throughput_rps=round(throughput_rps, 2),
        prob_columns=prob_cols,
        feature_names=bundle.feature_names,
    )


def automated_log_pipeline(
    file_path: str | Path,
    limit: int = 10_000,
    model_key: str = DEFAULT_MODEL_KEY,
) -> pd.DataFrame:
    """Notebook 10-compatible pipeline entrypoint for local verification scripts."""
    parsed_df = parse_raw_logs(file_path, limit=limit)
    if parsed_df.empty:
        raise ValueError("No log records found.")
    cleaned_df = clean_logs(parsed_df)
    engineered_df = automated_feature_engineering(cleaned_df, start_id=0)
    bundle = load_model_bundle(model_key)
    predictions_df = predict_attacks(engineered_df, bundle=bundle)
    return predictions_df[
        [
            "record_id",
            "timestamp",
            "ip_address",
            "predicted_label_encoded",
            "predicted_label",
            "prediction_probability",
        ]
    ]
