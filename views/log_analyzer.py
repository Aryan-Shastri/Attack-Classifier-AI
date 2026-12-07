"""Page 2 — Log Analyzer: File upload, schema verification, model selection, and batch inference."""

from __future__ import annotations

import streamlit as st

from src.config import (
    DEFAULT_CONFIDENCE_THRESHOLD,
    DEFAULT_MAX_RECORDS,
    DEFAULT_MODEL_KEY,
    LOG_COLUMNS,
    MAX_UPLOAD_MB,
    MODEL_REGISTRY,
    SAMPLES_DIR,
)
from src.exceptions import SentinelError
from src.log_parser import parse_uploaded_bytes
from src.model_loader import get_available_models
from src.pipeline import run_analysis_pipeline
from src.security import sanitize_filename
from src.ui_components import (
    clear_analysis_session,
    format_bytes,
    get_active_result,
    get_cached_model_bundle,
    render_hero,
)


def render() -> None:
    render_hero(
        "Log Analyzer",
        "Upload a supported log file to validate schema, extract behavioral and payload features, "
        "and run batch attack classification using a trusted local model.",
    )

    sample_path = SAMPLES_DIR / "sample_logs.jsonl"
    top_left, top_right = st.columns([2, 1])

    with top_right:
        st.markdown("#### Synthetic Demonstration Sample")
        st.caption(
            "Download a 12-record synthetic JSONL file (RFC 5737 documentation IPs, inert payloads) "
            "to test the pipeline end to end."
        )
        if sample_path.is_file():
            st.download_button(
                label="Download sample_logs.jsonl",
                data=sample_path.read_bytes(),
                file_name="sample_logs.jsonl",
                mime="application/json",
                width="stretch",
            )
        else:
            st.info("Sample file `samples/sample_logs.jsonl` not found.")

        if get_active_result() is not None:
            st.divider()
            if st.button("Clear Current Analysis", type="secondary", width="stretch"):
                clear_analysis_session()
                st.success("Session analysis data cleared.")
                st.rerun()

    with top_left:
        nonce = st.session_state.get("uploader_nonce", 0)
        uploaded = st.file_uploader(
            f"Upload log file (max {MAX_UPLOAD_MB} MiB — .log, .jsonl, .json, .csv)",
            type=["log", "jsonl", "json", "csv", "txt"],
            key=f"log_uploader_{nonce}",
            help="Uploaded data is processed in-memory for this session only and is never shared across sessions.",
        )

    with st.expander("Expected Input Schema (8-Field cj.log Format)", expanded=False):
        st.markdown(
            """
            Each record must contain the following 8 fields in order (for JSON arrays) or as named keys/columns (for JSON objects and CSV):
            - `field_0`: Primary request/payload field (string, list, dict, or `null`)
            - `field_1`: Secondary request/payload field (string, list, dict, or `null`)
            - `timestamp`: Event timestamp (e.g. `2026-01-15 09:00:01`)
            - `ip_address`: Primary source IPv4/IPv6 address
            - `possible_port`: Numeric TCP/UDP port (`1–65535`) or `null`
            - `user_agent`: HTTP User-Agent string or `null`
            - `language`: Language code (e.g. `en`) or `null`
            - `secondary_ip`: Secondary IP address or `null`
            """
        )
        st.code(", ".join(LOG_COLUMNS), language="text")

    if uploaded is None:
        active = get_active_result()
        if active is not None:
            st.info(
                f"Showing previously completed analysis **{active.analysis_id}** "
                f"for `{active.validation.filename}` ({active.validation.classifiable_records:,} events). "
                "Upload a new file to replace it, or click **Clear Current Analysis**."
            )
        return

    raw_bytes = uploaded.getvalue()
    safe_name = sanitize_filename(uploaded.name)

    m1, m2, m3 = st.columns(3)
    m1.metric("Selected Filename", safe_name)
    m2.metric("File Size", format_bytes(len(raw_bytes)))

    try:
        preview_res = parse_uploaded_bytes(
            raw_bytes,
            filename=safe_name,
            max_records=min(DEFAULT_MAX_RECORDS, 100_000),
        )
        m3.metric("Detected Format", preview_res.detected_format)
    except SentinelError as exc:
        m3.metric("Detected Format", "Invalid / Unsupported")
        st.error(f"Validation failed: {exc}")
        return

    st.success(
        f"Schema verified: **{preview_res.parsed_count:,}** valid record(s) parsed "
        f"({preview_res.rejected_count:,} rejected during parsing)."
    )
    if preview_res.rejection_reasons:
        with st.expander(f"Parse Warnings ({len(preview_res.rejection_reasons)} shown)", expanded=False):
            for reason in preview_res.rejection_reasons:
                st.warning(reason)

    st.subheader("Record Preview (First 10 Parsed Records)")
    preview_df = preview_res.df.head(10).copy()
    for col in ["field_0", "field_1"]:
        preview_df[col] = preview_df[col].astype(str)
    st.dataframe(preview_df, width="stretch", hide_index=True)

    st.divider()
    st.subheader("Classification Configuration")

    available_models = [m for m in get_available_models() if m["available"]]
    if not available_models:
        st.error("No trusted model artifacts were found in `models/`. Cannot run classification.")
        return

    model_keys = [m["key"] for m in available_models]
    default_idx = model_keys.index(DEFAULT_MODEL_KEY) if DEFAULT_MODEL_KEY in model_keys else 0

    cfg_col1, cfg_col2, cfg_col3 = st.columns([1.5, 1, 1])
    with cfg_col1:
        selected_model_key = st.selectbox(
            "Select Trusted Model",
            options=model_keys,
            index=default_idx,
            format_func=lambda k: MODEL_REGISTRY[k]["display_name"],
        )
    with cfg_col2:
        confidence_threshold = st.slider(
            "Low-Confidence Review Flag Threshold",
            min_value=0.10,
            max_value=0.95,
            value=DEFAULT_CONFIDENCE_THRESHOLD,
            step=0.05,
            help="Events with max predicted probability below this threshold are flagged as needs_review=True without altering the predicted class.",
        )
    with cfg_col3:
        max_records = st.number_input(
            "Max Records Limit",
            min_value=100,
            max_value=DEFAULT_MAX_RECORDS,
            value=DEFAULT_MAX_RECORDS,
            step=5000,
        )

    if st.button("Analyze Logs", type="primary", width="stretch"):
        progress_bar = st.progress(0, text="Starting analysis pipeline...")

        def _on_progress(pct: int, msg: str) -> None:
            progress_bar.progress(pct, text=msg)

        try:
            bundle = get_cached_model_bundle(selected_model_key)
            result = run_analysis_pipeline(
                raw_bytes=raw_bytes,
                filename=safe_name,
                model_key=selected_model_key,
                confidence_threshold=float(confidence_threshold),
                max_records=int(max_records),
                bundle=bundle,
                progress_callback=_on_progress,
            )
            st.session_state["analysis_result"] = result
            st.session_state.pop("selected_event_id", None)
            st.success(
                f"Analysis **{result.analysis_id}** complete: **{result.validation.classifiable_records:,}** "
                f"events classified in **{result.timings['total_seconds']:.3f}s** "
                f"({result.throughput_rps:,.1f} records/s)."
            )
            nav1, nav2 = st.columns(2)
            with nav1:
                if st.button("View Security Dashboard", key="goto_dash_after_run", width="stretch"):
                    st.session_state["current_page"] = "Security Dashboard"
                    st.rerun()
            with nav2:
                if st.button("Investigate Events", key="goto_inv_after_run", width="stretch"):
                    st.session_state["current_page"] = "Attack Investigation"
                    st.rerun()
        except SentinelError as exc:
            progress_bar.empty()
            st.error(f"Analysis failed: {exc}")
