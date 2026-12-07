"""Page 1 — Overview: Platform introduction, model status, capabilities, and limitations."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.config import (
    CATEGORY_DISPLAY_NAMES,
    COLORS,
    DEFAULT_REVIEW_PRIORITIES,
    MODEL_METADATA_PATH,
    OUTPUTS_DIR,
)
from src.exceptions import ModelLoadError
from src.model_loader import get_available_models, load_json_config
from src.ui_components import (
    get_active_result,
    render_empty_state,
    render_hero,
    render_kpi_card,
)


def render() -> None:
    render_hero(
        "Sentinel AI — Cybersecurity Log Intelligence",
        "On-demand batch log analysis and machine learning-based attack classification platform "
        "built on verified preprocessing and trained classification models.",
    )

    active = get_active_result()
    models_info = get_available_models()
    available_count = sum(1 for m in models_info if m["available"])

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card(
            "Default Model",
            "RF Extended",
            "12 engineered features | Macro F1: 73.86%",
            COLORS["accent_primary"],
        )
    with k2:
        render_kpi_card(
            "Available Models",
            f"{available_count} / {len(models_info)}",
            "Allowlisted local .joblib artifacts",
            COLORS["success"] if available_count == len(models_info) else COLORS["warning"],
        )
    with k3:
        render_kpi_card(
            "Attack Categories",
            "7 Classes",
            "6 attack indicators + unknown",
            COLORS["accent_secondary"],
        )
    with k4:
        session_status = (
            f"{active.validation.classifiable_records:,} Events"
            if active is not None
            else "No Active Run"
        )
        session_sub = (
            f"Run ID: {active.analysis_id}" if active is not None else "Upload a log file to begin"
        )
        render_kpi_card("Session Analysis", session_status, session_sub, COLORS["warning"])

    if active is None:
        render_empty_state(
            "Ready for On-Demand Log Analysis",
            "No log file has been analyzed in this session yet. Upload a supported log file "
            "or download the synthetic demonstration sample in the Log Analyzer to run real model inference.",
            button_label="Start Analysis in Log Analyzer",
            target_page="Log Analyzer",
            key="overview_start_btn",
        )
    else:
        st.success(
            f"Active analysis **{active.analysis_id}** loaded for `{active.validation.filename}` "
            f"({active.validation.classifiable_records:,} classified records using {active.model_display_name})."
        )
        if st.button("Open Security Dashboard", type="primary", key="overview_dash_btn"):
            st.session_state["current_page"] = "Security Dashboard"
            st.rerun()

    col_left, col_right = st.columns([1.15, 1])

    with col_left:
        st.subheader("Analysis Workflow")
        st.markdown(
            """
            1. **Upload & Validate** — Enforce size/record limits, detect format, and validate against the 8-field source schema.
            2. **Clean & Structure** — Normalize text, parse timestamps, validate IPv4/IPv6 addresses and ports, and flag duplicates.
            3. **Feature Engineering** — Compute temporal, per-IP behavioral (`request_count_so_far`, `time_gap_seconds`), and payload Shannon entropy features.
            4. **Training-Compatible Preprocessing** — Apply `log1p` transforms and missing-gap indicators exactly as configured during training.
            5. **Model Inference & Triage** — Generate predicted categories, uncalibrated `predict_proba()` scores, and indicative review flags.
            """
        )

        st.subheader("Supported Log Formats")
        st.markdown(
            """
            - **Original `cj.log`-compatible JSON records** (8-element JSON arrays per line or concatenated)
            - **Compatible JSON Lines** (`.jsonl` / `.log` containing 8-element arrays or schema-matched objects)
            - **Compatible JSON Array** (`.json` top-level list of 8-field records)
            - **Schema-matched CSV** (`.csv` with columns: `field_0`, `field_1`, `timestamp`, `ip_address`, `possible_port`, `user_agent`, `language`, `secondary_ip`)

            *Note: Arbitrary Apache, Nginx, IIS, Syslog, firewall, or Windows Event Log formats are not supported without a verified schema mapping.*
            """
        )

    with col_right:
        st.subheader("Model Availability Status")
        model_df = pd.DataFrame(
            [
                {
                    "Model": m["display_name"],
                    "Features": m["expected_features"],
                    "Size (MiB)": m["size_mib"],
                    "Status": "Available" if m["available"] else "Missing",
                }
                for m in models_info
            ]
        )
        st.dataframe(model_df, width="stretch", hide_index=True)

        st.subheader("Supported Attack Categories")
        cat_rows = [
            {
                "Internal Label": k,
                "Display Name": v,
                "Indicative Triage Priority": DEFAULT_REVIEW_PRIORITIES.get(k, "Unknown"),
            }
            for k, v in CATEGORY_DISPLAY_NAMES.items()
        ]
        st.dataframe(pd.DataFrame(cat_rows), width="stretch", hide_index=True)

    st.divider()
    hist_col, lim_col = st.columns([1.2, 1])

    with hist_col:
        st.subheader("Historical Temporal-Test Performance (Reference)")
        st.caption(
            "Measured on the 426,460-record temporal test split against rule-generated reference labels. "
            "This is NOT independent ground-truth detection accuracy."
        )
        comp_path = OUTPUTS_DIR / "final_model_comparison.csv"
        if comp_path.is_file():
            comp_df = pd.read_csv(comp_path)
            for col in ["Accuracy", "Balanced Accuracy", "Macro Precision", "Macro Recall", "Macro F1", "Weighted F1"]:
                if col in comp_df.columns:
                    comp_df[col] = (comp_df[col] * 100).round(2).astype(str) + "%"
            st.dataframe(comp_df, width="stretch", hide_index=True)
        else:
            st.info("Historical model comparison file (`outputs/final_model_comparison.csv`) is unavailable.")

    with lim_col:
        st.subheader("Important Model Limitations")
        try:
            meta = load_json_config(MODEL_METADATA_PATH)
            limitations = meta.get("limitations", [])
        except ModelLoadError:
            limitations = []

        if limitations:
            for item in limitations:
                st.markdown(f"- {item}")
        st.markdown(
            "- **Unknown is NOT benign:** `unknown` means the rule/model did not assign one of the 6 attack categories; it is not verified safe traffic.\n"
            "- **Reconnaissance is contextual:** Predicted reconnaissance indicates scanning/probing patterns and does not prove successful compromise.\n"
            "- **Cold-start history:** Behavioral features (`request_count_so_far`, `time_gap_seconds`) depend on prior events within the uploaded file."
        )
