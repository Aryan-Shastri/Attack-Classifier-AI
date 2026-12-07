"""Page 6 — Reports and Export: Sanitized CSV, JSON, and HTML report downloads."""

from __future__ import annotations

import json

import streamlit as st

from src.analytics import compute_category_summary
from src.config import MODEL_METADATA_PATH
from src.exceptions import ModelLoadError
from src.model_loader import load_json_config
from src.reporting import (
    build_html_report,
    build_json_report,
    prepare_export_dataframe,
)
from src.security import sanitize_dataframe_for_csv
from src.ui_components import get_active_result, render_empty_state, render_hero


def render() -> None:
    render_hero(
        "Reports and Export",
        "Download sanitized CSV datasets, structured JSON reports, and self-contained HTML summaries. "
        "CSV exports are protected against spreadsheet formula injection.",
    )

    result = get_active_result()
    if result is None:
        render_empty_state(
            "No Analysis Available to Export",
            "Run a log analysis in the Log Analyzer first to generate downloadable reports.",
            button_label="Go to Log Analyzer",
            target_page="Log Analyzer",
            key="rep_empty_cta",
        )
        return

    try:
        meta = load_json_config(MODEL_METADATA_PATH)
        limitations = meta.get("limitations", [])
    except ModelLoadError:
        limitations = [
            "Unknown labels are not verified benign traffic.",
            "Independent ground-truth validation is required.",
        ]

    st.markdown(
        f"**Active Run:** `{result.analysis_id}` | **Timestamp:** `{result.analysis_timestamp_utc}` | "
        f"**Model:** `{result.model_display_name}` | **Classified Events:** `{result.validation.classifiable_records:,}`"
    )

    include_sensitive = st.checkbox(
        "Include raw payloads, User-Agent strings, and secondary IPs in CSV exports (excluded by default for privacy)",
        value=False,
    )
    if include_sensitive:
        st.warning(
            "Sensitive fields (`raw_payload`, `user_agent`, `secondary_ip`) will be included in CSV downloads. "
            "Handle exported files according to your organization's data protection policy."
        )

    full_export_df = prepare_export_dataframe(result.events_df, include_sensitive=include_sensitive)
    filtered_source = st.session_state.get("filtered_events_df", result.events_df)
    filtered_export_df = prepare_export_dataframe(filtered_source, include_sensitive=include_sensitive)
    cat_summary_df = sanitize_dataframe_for_csv(compute_category_summary(result.events_df))

    json_report_str = build_json_report(result, limitations=limitations)
    html_report_str = build_html_report(result, limitations=limitations)
    metadata_str = json.dumps(
        {
            "analysis_id": result.analysis_id,
            "analysis_timestamp_utc": result.analysis_timestamp_utc,
            "model_key": result.model_key,
            "model_display_name": result.model_display_name,
            "confidence_threshold": result.confidence_threshold,
            "timings": result.timings,
            "throughput_rps": result.throughput_rps,
            "feature_names": result.feature_names,
            "validation": result.validation.__dict__,
        },
        indent=2,
    )

    c1, c2, c3 = st.columns(3)
    with c1:
        st.download_button(
            label="Complete Classified Events (CSV)",
            data=full_export_df.to_csv(index=False).encode("utf-8"),
            file_name=f"sentinel_events_{result.analysis_id}.csv",
            mime="text/csv",
            width="stretch",
        )
        st.download_button(
            label="JSON Analysis Report",
            data=json_report_str.encode("utf-8"),
            file_name=f"sentinel_report_{result.analysis_id}.json",
            mime="application/json",
            width="stretch",
        )

    with c2:
        st.download_button(
            label=f"Filtered Events CSV ({len(filtered_export_df):,} rows)",
            data=filtered_export_df.to_csv(index=False).encode("utf-8"),
            file_name=f"sentinel_filtered_{result.analysis_id}.csv",
            mime="text/csv",
            width="stretch",
        )
        st.download_button(
            label="Model & Processing Metadata (JSON)",
            data=metadata_str.encode("utf-8"),
            file_name=f"sentinel_metadata_{result.analysis_id}.json",
            mime="application/json",
            width="stretch",
        )

    with c3:
        st.download_button(
            label="Attack-Category Summary (CSV)",
            data=cat_summary_df.to_csv(index=False).encode("utf-8"),
            file_name=f"sentinel_summary_{result.analysis_id}.csv",
            mime="text/csv",
            width="stretch",
        )
        st.download_button(
            label="Human-Readable HTML Report",
            data=html_report_str.encode("utf-8"),
            file_name=f"sentinel_report_{result.analysis_id}.html",
            mime="text/html",
            width="stretch",
        )

    st.divider()
    st.subheader("Report Summary Preview")
    st.dataframe(cat_summary_df, width="stretch", hide_index=True)
