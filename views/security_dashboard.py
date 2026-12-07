"""Page 3 — Security Dashboard: Interactive visualizations of actual uploaded-file results."""

from __future__ import annotations

import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.analytics import compute_category_summary, compute_dashboard_kpis
from src.config import CATEGORY_COLORS, CATEGORY_DISPLAY_NAMES, COLORS
from src.ui_components import (
    apply_plotly_theme,
    get_active_result,
    render_empty_state,
    render_hero,
    render_kpi_card,
)

_DAY_NAMES = {0: "Mon", 1: "Tue", 2: "Wed", 3: "Thu", 4: "Fri", 5: "Sat", 6: "Sun"}


def render() -> None:
    render_hero(
        "Security Dashboard",
        "Interactive analytics computed directly from the current session's classified log events.",
    )

    result = get_active_result()
    if result is None:
        render_empty_state(
            "No Analysis Results Available",
            "Upload and analyze a log file in the Log Analyzer to populate this dashboard with real predictions.",
            button_label="Go to Log Analyzer",
            target_page="Log Analyzer",
            key="dash_empty_cta",
        )
        return

    df = result.events_df
    kpis = compute_dashboard_kpis(result)
    cat_df = compute_category_summary(df)

    st.caption(
        f"Analysis ID: **{result.analysis_id}** | File: `{result.validation.filename}` | "
        f"Model: **{result.model_display_name}** | Probabilities are uncalibrated model scores, not detection accuracy."
    )

    # Row 1 KPIs
    r1c1, r1c2, r1c3, r1c4, r1c5 = st.columns(5)
    with r1c1:
        render_kpi_card("Processed Records", f"{kpis['total_processed']:,}", "Parsed from upload")
    with r1c2:
        render_kpi_card(
            "Classified Records",
            f"{kpis['classified_records']:,}",
            f"Rejected: {kpis['rejected_records']:,}",
            COLORS["success"] if kpis["rejected_records"] == 0 else COLORS["warning"],
        )
    with r1c3:
        render_kpi_card(
            "Attack Indicators",
            f"{kpis['recognized_attack_predictions']:,}",
            "Non-unknown predictions",
            COLORS["danger"],
        )
    with r1c4:
        render_kpi_card(
            "Unknown Predictions",
            f"{kpis['unknown_predictions']:,}",
            "Not verified benign",
            COLORS["unknown"],
        )
    with r1c5:
        render_kpi_card(
            "Needs Review",
            f"{kpis['needs_review_count']:,}",
            f"Score < {result.confidence_threshold:.2f} | High-pri: {kpis['high_priority_count']:,}",
            COLORS["warning"],
        )

    # Row 2 KPIs
    r2c1, r2c2, r2c3, r2c4 = st.columns(4)
    with r2c1:
        render_kpi_card("Unique Source IPs", f"{kpis['unique_source_ips']:,}", "Distinct valid IPv4/IPv6")
    with r2c2:
        render_kpi_card(
            "Top Predicted Category",
            kpis["top_category"],
            f"{kpis['top_category_count']:,} event(s)",
            COLORS["accent_secondary"],
        )
    with r2c3:
        render_kpi_card("Processing Duration", f"{kpis['processing_seconds']:.3f}s", "End-to-end batch time")
    with r2c4:
        render_kpi_card("Throughput", f"{kpis['throughput_rps']:,.1f} rec/s", "Measured on this run")

    st.divider()

    # Category Distribution & Share
    c1, c2 = st.columns([1.2, 1])
    color_map = {
        CATEGORY_DISPLAY_NAMES.get(k, k): v for k, v in CATEGORY_COLORS.items()
    }

    with c1:
        fig_bar = px.bar(
            cat_df,
            x="display_category",
            y="count",
            color="display_category",
            color_discrete_map=color_map,
            text="count",
        )
        fig_bar.update_traces(textposition="outside")
        fig_bar.update_layout(showlegend=False)
        apply_plotly_theme(
            fig_bar,
            title="Predicted Attack-Category Distribution",
            xaxis_title="Predicted Category",
            yaxis_title="Event Count",
        )
        st.plotly_chart(fig_bar, width="stretch")

    with c2:
        fig_pie = px.pie(
            cat_df,
            names="display_category",
            values="count",
            color="display_category",
            color_discrete_map=color_map,
            hole=0.5,
        )
        apply_plotly_theme(fig_pie, title="Category Percentage Breakdown")
        st.plotly_chart(fig_pie, width="stretch")

    # Activity Over Time & Hourly/Daily
    t1, t2 = st.columns(2)
    with t1:
        ts_df = df.dropna(subset=["timestamp"]).copy()
        if not ts_df.empty:
            span_seconds = (ts_df["timestamp"].max() - ts_df["timestamp"].min()).total_seconds()
            freq = "1min" if span_seconds <= 7200 else ("1h" if span_seconds <= 172800 else "1D")
            timeline = (
                ts_df.assign(bucket=ts_df["timestamp"].dt.floor(freq))
                .groupby(["bucket", "display_category"])
                .size()
                .reset_index(name="count")
            )
            fig_time = px.line(
                timeline,
                x="bucket",
                y="count",
                color="display_category",
                color_discrete_map=color_map,
                markers=True,
            )
            apply_plotly_theme(
                fig_time,
                title=f"Event Activity Over Time (Bucket: {freq})",
                xaxis_title="Timestamp",
                yaxis_title="Events",
            )
            st.plotly_chart(fig_time, width="stretch")
        else:
            st.info("No valid timestamps available for timeline chart.")

    with t2:
        hourly = df.groupby(["hour", "display_category"]).size().reset_index(name="count")
        fig_hour = px.bar(
            hourly,
            x="hour",
            y="count",
            color="display_category",
            color_discrete_map=color_map,
        )
        apply_plotly_theme(
            fig_hour,
            title="Hourly Activity Distribution (0–23h)",
            xaxis_title="Hour of Day",
            yaxis_title="Events",
        )
        st.plotly_chart(fig_hour, width="stretch")

    # Day-wise Activity & Category-Hour Heatmap
    d1, d2 = st.columns(2)
    with d1:
        daily = (
            df.assign(day_name=df["day_of_week"].map(_DAY_NAMES))
            .groupby(["day_of_week", "day_name"])
            .size()
            .reset_index(name="count")
            .sort_values("day_of_week")
        )
        fig_day = px.bar(
            daily,
            x="day_name",
            y="count",
            text="count",
            color_discrete_sequence=[COLORS["accent_primary"]],
        )
        fig_day.update_traces(textposition="outside")
        apply_plotly_theme(
            fig_day,
            title="Day-Wise Event Activity",
            xaxis_title="Day of Week",
            yaxis_title="Events",
        )
        st.plotly_chart(fig_day, width="stretch")

    with d2:
        heat = df.pivot_table(
            index="display_category",
            columns="hour",
            values="record_id",
            aggfunc="count",
            fill_value=0,
        )
        fig_heat = go.Figure(
            data=go.Heatmap(
                z=heat.values,
                x=[str(h) for h in heat.columns],
                y=list(heat.index),
                colorscale="Blues",
            )
        )
        apply_plotly_theme(
            fig_heat,
            title="Attack Category vs. Hour Heatmap",
            xaxis_title="Hour of Day",
            yaxis_title="Predicted Category",
        )
        st.plotly_chart(fig_heat, width="stretch")

    # Top Source IPs & Model Probability Score Distribution
    ip_col, score_col = st.columns(2)
    with ip_col:
        top_ips = (
            df.groupby(["ip_address", "display_category"])
            .size()
            .reset_index(name="count")
        )
        top_10_ip_list = df["ip_address"].value_counts().head(10).index
        top_ips = top_ips[top_ips["ip_address"].isin(top_10_ip_list)]
        fig_ip = px.bar(
            top_ips,
            x="count",
            y="ip_address",
            color="display_category",
            orientation="h",
            color_discrete_map=color_map,
        )
        apply_plotly_theme(
            fig_ip,
            title="Top 10 Source IPs by Predicted Category",
            xaxis_title="Event Count",
            yaxis_title="Source IP",
        )
        st.plotly_chart(fig_ip, width="stretch")

    with score_col:
        fig_prob = px.histogram(
            df,
            x="prediction_probability",
            nbins=25,
            color="display_category",
            color_discrete_map=color_map,
        )
        fig_prob.add_vline(
            x=result.confidence_threshold,
            line_dash="dash",
            line_color=COLORS["warning"],
            annotation_text=f"Review threshold ({result.confidence_threshold:.2f})",
        )
        apply_plotly_theme(
            fig_prob,
            title="Model Probability Score Distribution (Uncalibrated)",
            xaxis_title="Max Predicted Class Probability",
            yaxis_title="Events",
        )
        st.plotly_chart(fig_prob, width="stretch")

    # Payload Presence & Behavioral Feature Distributions
    p_col, b_col = st.columns(2)
    with p_col:
        payload_df = (
            df.assign(
                payload_status=df["has_payload"].map({1: "Payload Present", 0: "No Payload"})
            )
            .groupby(["display_category", "payload_status"])
            .size()
            .reset_index(name="count")
        )
        fig_pay = px.bar(
            payload_df,
            x="display_category",
            y="count",
            color="payload_status",
            barmode="group",
            color_discrete_map={
                "Payload Present": COLORS["accent_primary"],
                "No Payload": COLORS["unknown"],
            },
        )
        apply_plotly_theme(
            fig_pay,
            title="Payload Presence by Predicted Category",
            xaxis_title="Predicted Category",
            yaxis_title="Events",
        )
        st.plotly_chart(fig_pay, width="stretch")

    with b_col:
        behav_feature = st.selectbox(
            "Behavioral / Payload Feature Distribution",
            options=["payload_entropy", "payload_length", "request_count_so_far", "time_gap_seconds"],
            index=0,
        )
        plot_df = df.dropna(subset=[behav_feature])
        fig_behav = px.box(
            plot_df,
            x="display_category",
            y=behav_feature,
            color="display_category",
            color_discrete_map=color_map,
        )
        fig_behav.update_layout(showlegend=False)
        apply_plotly_theme(
            fig_behav,
            title=f"Distribution of {behav_feature} by Category",
            xaxis_title="Predicted Category",
            yaxis_title=behav_feature,
            height=330,
        )
        st.plotly_chart(fig_behav, width="stretch")
