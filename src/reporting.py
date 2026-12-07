"""Safe CSV, JSON, and HTML report generation with formula-injection and XSS protections."""

from __future__ import annotations

import json
from typing import Any

import pandas as pd

from src.analytics import compute_category_summary, compute_dashboard_kpis
from src.pipeline import AnalysisResult
from src.security import escape_html, sanitize_dataframe_for_csv

DEFAULT_EXPORT_COLUMNS = [
    "record_id",
    "timestamp",
    "ip_address",
    "predicted_label",
    "display_category",
    "predicted_label_encoded",
    "prediction_probability",
    "needs_review",
    "review_priority",
    "hour",
    "day_of_week",
    "is_weekend",
    "request_count_so_far",
    "time_gap_seconds",
    "has_secondary_ip",
    "time_gap_missing",
    "payload_length",
    "payload_entropy",
    "has_payload",
    "user_agent_length",
    "has_user_agent",
    "possible_port",
    "language",
    "is_duplicate",
]

SENSITIVE_EXPORT_COLUMNS = [
    "raw_payload",
    "user_agent",
    "secondary_ip",
]


def prepare_export_dataframe(
    events_df: pd.DataFrame,
    include_sensitive: bool = False,
) -> pd.DataFrame:
    """Select safe export columns (excluding raw payloads/UAs by default) and sanitize for CSV."""
    cols = [c for c in DEFAULT_EXPORT_COLUMNS if c in events_df.columns]
    if include_sensitive:
        cols.extend([c for c in SENSITIVE_EXPORT_COLUMNS if c in events_df.columns])
    export_df = events_df[cols].copy()
    if "timestamp" in export_df.columns:
        export_df["timestamp"] = export_df["timestamp"].astype(str)
    return sanitize_dataframe_for_csv(export_df)


def build_json_report(
    result: AnalysisResult,
    limitations: list[str],
) -> str:
    """Build a structured JSON analysis report."""
    kpis = compute_dashboard_kpis(result)
    cat_summary = compute_category_summary(result.events_df).to_dict(orient="records")
    val = result.validation

    payload: dict[str, Any] = {
        "analysis_id": result.analysis_id,
        "analysis_timestamp_utc": result.analysis_timestamp_utc,
        "model": {
            "key": result.model_key,
            "display_name": result.model_display_name,
            "confidence_threshold": result.confidence_threshold,
            "expected_features": result.feature_names,
        },
        "input_validation": {
            "filename": val.filename,
            "detected_format": val.detected_format,
            "file_size_bytes": val.file_size_bytes,
            "total_input_records": val.total_input_records,
            "parsed_records": val.parsed_records,
            "rejected_total_records": val.rejected_total_records,
            "invalid_timestamp_records": val.invalid_timestamp_records,
            "invalid_ip_records": val.invalid_ip_records,
            "invalid_port_records": val.invalid_port_records,
            "duplicate_records": val.duplicate_records,
            "classifiable_records": val.classifiable_records,
            "truncated_at_limit": val.truncated_at_limit,
            "warnings": val.warnings,
        },
        "summary_metrics": kpis,
        "category_distribution": cat_summary,
        "timings": result.timings,
        "limitations": limitations,
    }
    return json.dumps(payload, indent=2)


def build_html_report(
    result: AnalysisResult,
    limitations: list[str],
) -> str:
    """Build a self-contained, XSS-safe HTML analysis report."""
    kpis = compute_dashboard_kpis(result)
    cat_df = compute_category_summary(result.events_df)
    val = result.validation

    cat_rows = "\n".join(
        f"<tr><td>{escape_html(row['display_category'])}</td>"
        f"<td><code>{escape_html(row['predicted_label'])}</code></td>"
        f"<td>{int(row['count']):,}</td>"
        f"<td>{float(row['percentage']):.2f}%</td></tr>"
        for _, row in cat_df.iterrows()
    )

    limitation_items = "\n".join(
        f"<li>{escape_html(item)}</li>" for item in limitations
    )
    warning_items = (
        "\n".join(f"<li>{escape_html(w)}</li>" for w in val.warnings)
        if val.warnings
        else "<li>No validation warnings.</li>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sentinel AI Analysis Report — {escape_html(result.analysis_id)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #080D17; color: #F1F5F9; margin: 0; padding: 32px; line-height: 1.5; }}
  .container {{ max-width: 960px; margin: 0 auto; }}
  h1, h2 {{ color: #38BDF8; margin-top: 28px; }}
  .card {{ background: #111B2B; border: 1px solid #243247; border-radius: 10px; padding: 20px; margin: 16px 0; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }}
  .kpi {{ background: #172337; border: 1px solid #243247; border-radius: 8px; padding: 14px; }}
  .kpi-label {{ color: #94A3B8; font-size: 12px; text-transform: uppercase; }}
  .kpi-value {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #243247; }}
  th {{ color: #94A3B8; font-size: 13px; }}
  .note {{ color: #94A3B8; font-size: 13px; }}
</style>
</head>
<body>
<div class="container">
  <h1>Sentinel AI — Cybersecurity Log Analysis Report</h1>
  <p class="note">
    Analysis ID: <strong>{escape_html(result.analysis_id)}</strong> |
    Generated: <strong>{escape_html(result.analysis_timestamp_utc)}</strong> |
    Model: <strong>{escape_html(result.model_display_name)}</strong>
  </p>

  <div class="grid">
    <div class="kpi"><div class="kpi-label">Processed Records</div><div class="kpi-value">{kpis['total_processed']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Classified Records</div><div class="kpi-value">{kpis['classified_records']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Rejected Records</div><div class="kpi-value">{kpis['rejected_records']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Unknown Predictions</div><div class="kpi-value">{kpis['unknown_predictions']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Unique Source IPs</div><div class="kpi-value">{kpis['unique_source_ips']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Duration (s)</div><div class="kpi-value">{kpis['processing_seconds']:.3f}s</div></div>
  </div>

  <div class="card">
    <h2>Predicted Attack-Category Distribution</h2>
    <table>
      <thead><tr><th>Category</th><th>Internal Label</th><th>Count</th><th>Share</th></tr></thead>
      <tbody>{cat_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Input Validation Summary</h2>
    <p>File: <strong>{escape_html(val.filename)}</strong> ({escape_html(val.detected_format)}, {val.file_size_bytes:,} bytes)</p>
    <ul>
      <li>Invalid timestamps: {val.invalid_timestamp_records:,}</li>
      <li>Invalid primary IPs: {val.invalid_ip_records:,}</li>
      <li>Invalid ports: {val.invalid_port_records:,}</li>
      <li>Duplicate raw records: {val.duplicate_records:,}</li>
    </ul>
    <h3>Validation Warnings</h3>
    <ul>{warning_items}</ul>
  </div>

  <div class="card">
    <h2>Model Limitations &amp; Interpretation Notice</h2>
    <p class="note">Predictions are indicative triage signals generated by a machine learning model trained on rule-derived labels. Unknown predictions are not verified benign traffic.</p>
    <ul>{limitation_items}</ul>
  </div>
</div>
</body>
</html>"""
