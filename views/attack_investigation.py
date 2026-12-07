"""Page 4 — Attack Investigation: Filterable event explorer and single-record inspector."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from src.config import CATEGORY_DISPLAY_NAMES, COLORS
from src.security import escape_html
from src.ui_components import (
    apply_plotly_theme,
    get_active_result,
    priority_badge_html,
    render_empty_state,
    render_hero,
)


def render() -> None:
    render_hero(
        "Attack Investigation",
        "Search, filter, and inspect individual classified security events. "
        "All payloads and user-agent strings are treated as untrusted text and escaped.",
    )

    result = get_active_result()
    if result is None:
        render_empty_state(
            "No Events to Investigate",
            "Run an analysis in the Log Analyzer first to inspect predicted events and per-record probabilities.",
            button_label="Go to Log Analyzer",
            target_page="Log Analyzer",
            key="inv_empty_cta",
        )
        return

    df = result.events_df.copy()

    with st.expander("Filter Events", expanded=True):
        f1, f2, f3, f4 = st.columns(4)
        with f1:
            categories = sorted(df["display_category"].unique().tolist())
            selected_cats = st.multiselect(
                "Predicted Category",
                options=categories,
                default=categories,
            )
        with f2:
            priorities = sorted(df["review_priority"].unique().tolist())
            selected_prios = st.multiselect(
                "Review Priority",
                options=priorities,
                default=priorities,
            )
        with f3:
            ip_query = st.text_input("Source IP Filter (contains)", value="").strip()
        with f4:
            min_prob, max_prob = st.slider(
                "Model Probability Score",
                min_value=0.0,
                max_value=1.0,
                value=(0.0, 1.0),
                step=0.05,
            )

        f5, f6, f7, f8 = st.columns(4)
        with f5:
            payload_filter = st.selectbox(
                "Payload Availability",
                options=["All", "Has Payload", "No Payload"],
            )
        with f6:
            ua_filter = st.selectbox(
                "User-Agent Availability",
                options=["All", "Has User-Agent", "No User-Agent"],
            )
        with f7:
            review_only = st.checkbox(
                f"Low-Confidence Only (< {result.confidence_threshold:.2f})",
                value=False,
            )
        with f8:
            valid_ts = df["timestamp"].dropna()
            if not valid_ts.empty:
                min_d = valid_ts.min().date()
                max_d = valid_ts.max().date()
                date_range = st.date_input(
                    "Date Range",
                    value=(min_d, max_d),
                    min_value=min_d,
                    max_value=max_d,
                )
            else:
                date_range = None

    # Apply filters
    mask = df["display_category"].isin(selected_cats) & df["review_priority"].isin(selected_prios)
    mask &= df["prediction_probability"].between(min_prob, max_prob, inclusive="both")

    if ip_query:
        mask &= df["ip_address"].astype(str).str.contains(ip_query, case=False, na=False, regex=False)
    if payload_filter == "Has Payload":
        mask &= df["has_payload"] == 1
    elif payload_filter == "No Payload":
        mask &= df["has_payload"] == 0

    if ua_filter == "Has User-Agent":
        mask &= df["has_user_agent"] == 1
    elif ua_filter == "No User-Agent":
        mask &= df["has_user_agent"] == 0

    if review_only:
        mask &= df["needs_review"] == True

    if date_range and isinstance(date_range, (tuple, list)) and len(date_range) == 2:
        start_d, end_d = date_range
        mask &= df["timestamp"].dt.date.between(start_d, end_d)

    filtered = df.loc[mask].copy()
    st.session_state["filtered_events_df"] = filtered

    st.markdown(f"Showing **{len(filtered):,}** of **{len(df):,}** classified event(s).")

    if filtered.empty:
        st.info("No events match the current filter criteria.")
        return

    # Pagination
    page_size = 50
    total_pages = max(1, (len(filtered) + page_size - 1) // page_size)
    p_col1, _ = st.columns([1, 3])
    with p_col1:
        page_num = st.number_input("Page", min_value=1, max_value=total_pages, value=1, step=1)

    start_idx = (int(page_num) - 1) * page_size
    page_df = filtered.iloc[start_idx : start_idx + page_size]

    display_cols = [
        "record_id",
        "timestamp",
        "ip_address",
        "display_category",
        "prediction_probability",
        "review_priority",
        "needs_review",
        "payload_preview",
        "user_agent",
        "request_count_so_far",
        "time_gap_seconds",
    ]
    display_cols = [c for c in display_cols if c in page_df.columns]
    st.dataframe(page_df[display_cols], width="stretch", hide_index=True)

    st.divider()
    st.subheader("Single Event Inspector")

    record_options = filtered["record_id"].head(500).tolist()
    selected_id = st.selectbox(
        "Select Record ID to Inspect (from first 500 filtered events)",
        options=record_options,
    )

    event_row = filtered.loc[filtered["record_id"] == selected_id].iloc[0]

    i1, i2 = st.columns([1.1, 1])
    with i1:
        st.markdown(
            f"""
            <div class="sentinel-card">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.6rem;">
                    <strong style="font-size:1.05rem; color:#F1F5F9;">Record #{int(event_row['record_id'])} — {escape_html(event_row['display_category'])}</strong>
                    {priority_badge_html(str(event_row['review_priority']))}
                </div>
                <p style="color:#94A3B8; margin:0.2rem 0;">
                    <strong>Timestamp:</strong> {escape_html(event_row['timestamp'])} &nbsp;|&nbsp;
                    <strong>Source IP:</strong> {escape_html(event_row['ip_address'])} &nbsp;|&nbsp;
                    <strong>Port:</strong> {escape_html(event_row.get('possible_port', 'N/A'))}
                </p>
                <p style="color:#94A3B8; margin:0.2rem 0;">
                    <strong>Model Probability Score:</strong> {float(event_row['prediction_probability']):.4f} &nbsp;|&nbsp;
                    <strong>Needs Review:</strong> {bool(event_row['needs_review'])}
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown("**Extracted Payload (Escaped Plain Text)**")
        raw_payload = str(event_row.get("raw_payload", "") or "")
        if raw_payload:
            st.markdown(
                f'<div class="sentinel-code-block">{escape_html(raw_payload)}</div>',
                unsafe_allow_html=True,
            )
        else:
            st.caption("No payload present in `field_0` or `field_1`.")

        st.markdown("**User-Agent (Escaped Plain Text)**")
        ua_text = str(event_row.get("user_agent", "") or "")
        st.markdown(
            f'<div class="sentinel-code-block">{escape_html(ua_text) if ua_text else "(empty)"}</div>',
            unsafe_allow_html=True,
        )

        # Indicative model characteristics (explicitly not proven causal explanations)
        st.markdown("**Indicative Model Characteristics**")
        st.caption(
            "These observations reflect input feature values passed to the model, not proven root-cause explanations."
        )
        cues = []
        if int(event_row.get("has_payload", 0)) == 1:
            cues.append(
                f"Payload present ({int(event_row.get('payload_length', 0))} chars, "
                f"entropy {float(event_row.get('payload_entropy', 0.0)):.2f} bits/char)."
            )
        else:
            cues.append("No payload extracted; classification relies on temporal/behavioral and User-Agent features.")
        cues.append(
            f"Cumulative requests from this IP in file: {int(event_row.get('request_count_so_far', 1))}."
        )
        if pd.notna(event_row.get("time_gap_seconds")):
            cues.append(f"Time gap since previous event from IP: {float(event_row['time_gap_seconds']):.2f}s.")
        else:
            cues.append("First observed event for this IP in the uploaded file (time_gap_missing=1).")
        for cue in cues:
            st.markdown(f"- {cue}")

    with i2:
        # Per-class probability distribution
        prob_rows = []
        for col in result.prob_columns:
            internal_lbl = col.replace("prob_", "", 1)
            prob_rows.append(
                {
                    "Category": CATEGORY_DISPLAY_NAMES.get(internal_lbl, internal_lbl),
                    "Probability": float(event_row[col]),
                }
            )
        if prob_rows:
            prob_df = pd.DataFrame(prob_rows).sort_values("Probability", ascending=True)
            fig_probs = px.bar(
                prob_df,
                x="Probability",
                y="Category",
                orientation="h",
                color_discrete_sequence=[COLORS["accent_primary"]],
            )
            fig_probs.update_xaxes(range=[0, 1.05])
            apply_plotly_theme(
                fig_probs,
                title="Per-Class Model Probability Distribution (Uncalibrated)",
                xaxis_title="Probability",
                yaxis_title="",
                height=290,
            )
            st.plotly_chart(fig_probs, width="stretch")

        st.markdown("**Extracted Model Input Features (Pre-Log1p)**")
        feat_rows = [
            {"Feature": f, "Value": event_row.get(f, "N/A")}
            for f in result.feature_names
        ]
        st.dataframe(pd.DataFrame(feat_rows), width="stretch", hide_index=True)
