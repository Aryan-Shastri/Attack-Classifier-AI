"""Page 5 — Model Intelligence: Historical evaluation, imbalance analysis, and artifacts."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from src.config import COLORS, FIGURES_DIR, MODEL_METADATA_PATH, OUTPUTS_DIR
from src.exceptions import ModelLoadError
from src.model_loader import load_json_config
from src.ui_components import apply_plotly_theme, render_hero


def render() -> None:
    render_hero(
        "Model Intelligence",
        "Verified historical evaluation metrics, dataset imbalance analysis, computational benchmarks, "
        "and model limitations from Practicals 6, 9, and 10.",
    )

    st.info(
        "**Why Accuracy Alone Is Insufficient:** In the 426,460-record temporal test split, "
        "`reconnaissance` alone accounts for 402,135 records (~94.3%). A Dummy Classifier achieves "
        "**94.30% accuracy** with only **19.41% Macro F1**. Therefore, **Macro F1** and **Balanced Accuracy** "
        "are used to compare models across minority attack classes."
    )

    comp_path = OUTPUTS_DIR / "final_model_comparison.csv"
    if comp_path.is_file():
        comp_df = pd.read_csv(comp_path)
        st.subheader("Model Comparison (Temporal Test Set — 426,460 Records)")

        display_df = comp_df.copy()
        metric_cols = [
            "Accuracy",
            "Balanced Accuracy",
            "Macro Precision",
            "Macro Recall",
            "Macro F1",
            "Weighted F1",
        ]
        for col in metric_cols:
            if col in display_df.columns:
                display_df[col] = (display_df[col] * 100).round(2).astype(str) + "%"
        st.dataframe(display_df, width="stretch", hide_index=True)

        melted = comp_df.melt(
            id_vars="Model",
            value_vars=["Accuracy", "Balanced Accuracy", "Macro F1"],
            var_name="Metric",
            value_name="Score",
        )
        melted["Score (%)"] = melted["Score"] * 100
        fig_comp = px.bar(
            melted,
            x="Model",
            y="Score (%)",
            color="Metric",
            barmode="group",
            color_discrete_map={
                "Accuracy": COLORS["unknown"],
                "Balanced Accuracy": COLORS["accent_secondary"],
                "Macro F1": COLORS["accent_primary"],
            },
        )
        apply_plotly_theme(
            fig_comp,
            title="Accuracy vs. Balanced Accuracy vs. Macro F1 Across All 7 Models",
            xaxis_title="Model",
            yaxis_title="Score (%)",
            height=400,
        )
        st.plotly_chart(fig_comp, width="stretch")
    else:
        st.warning("`outputs/final_model_comparison.csv` is unavailable.")

    col_bal, col_perf = st.columns(2)
    with col_bal:
        st.subheader("Dataset Imbalance & Per-Class Support")
        bal_path = OUTPUTS_DIR / "dataset_balancing_summary.csv"
        if bal_path.is_file():
            bal_df = pd.read_csv(bal_path)
            st.dataframe(bal_df, width="stretch", hide_index=True)
            st.caption(
                "Note: `code_injection` (0 test records), `xss` (0 test records), and `sqli` (1 test record) "
                "highlight temporal-split coverage limits."
            )
        else:
            st.info("`outputs/dataset_balancing_summary.csv` is unavailable.")

    with col_perf:
        st.subheader("Computational Prediction Benchmark (10,000 Records)")
        perf_path = OUTPUTS_DIR / "computational_performance.csv"
        if perf_path.is_file():
            perf_df = pd.read_csv(perf_path)
            st.dataframe(perf_df, width="stretch", hide_index=True)
        else:
            st.info("`outputs/computational_performance.csv` is unavailable.")

    st.divider()
    st.subheader("Feature Importance (Extended Models)")
    fi1, fi2 = st.columns(2)

    with fi1:
        rf_fi_path = OUTPUTS_DIR / "rf_extended_feature_importance.csv"
        if rf_fi_path.is_file():
            rf_fi = pd.read_csv(rf_fi_path).sort_values("Importance", ascending=True)
            fig_rf = px.bar(
                rf_fi,
                x="Importance",
                y="Feature",
                orientation="h",
                color_discrete_sequence=[COLORS["accent_primary"]],
            )
            apply_plotly_theme(
                fig_rf,
                title="Random Forest Extended — Feature Importance",
                xaxis_title="Importance",
                yaxis_title="",
                height=380,
            )
            st.plotly_chart(fig_rf, width="stretch")
        else:
            st.info("Random Forest Extended feature importance CSV is unavailable.")

    with fi2:
        dt_fi_path = OUTPUTS_DIR / "dt_extended_feature_importance.csv"
        if dt_fi_path.is_file():
            dt_fi = pd.read_csv(dt_fi_path).sort_values("Importance", ascending=True)
            fig_dt = px.bar(
                dt_fi,
                x="Importance",
                y="Feature",
                orientation="h",
                color_discrete_sequence=[COLORS["accent_secondary"]],
            )
            apply_plotly_theme(
                fig_dt,
                title="Decision Tree Extended — Feature Importance",
                xaxis_title="Importance",
                yaxis_title="",
                height=380,
            )
            st.plotly_chart(fig_dt, width="stretch")
        else:
            st.info("Decision Tree Extended feature importance CSV is unavailable.")

    st.divider()
    st.subheader("Saved Confusion Matrices (Historical Evaluation Figures)")
    cm_options = {
        "Random Forest — Extended (Normalized)": FIGURES_DIR / "rf_extended_normalized_matrix.png",
        "Random Forest — Extended (Counts)": FIGURES_DIR / "rf_extended_confusion_matrix.png",
        "Decision Tree — Extended (Normalized)": FIGURES_DIR / "dt_extended_normalized_matrix.png",
        "Logistic Regression — Extended (Normalized)": FIGURES_DIR / "18_lr_extended_normalized.png",
        "Random Forest — Baseline (Normalized)": FIGURES_DIR / "rf_baseline_normalized_matrix.png",
        "Decision Tree — Baseline (Normalized)": FIGURES_DIR / "dt_baseline_normalized_matrix.png",
        "Logistic Regression — Baseline (Normalized)": FIGURES_DIR / "17_lr_baseline_normalized.png",
        "Dummy Classifier": FIGURES_DIR / "14_dummy_confusion_matrix.png",
    }
    chosen_cm = st.selectbox("Select Saved Confusion Matrix Figure", options=list(cm_options.keys()))
    cm_path = cm_options[chosen_cm]
    if cm_path.is_file():
        st.image(str(cm_path), caption=chosen_cm, width="stretch")
    else:
        st.warning(f"Saved figure `{cm_path.name}` is unavailable.")

    st.divider()
    st.subheader("Model Limitations & Governance")
    try:
        meta = load_json_config(MODEL_METADATA_PATH)
        for item in meta.get("limitations", []):
            st.markdown(f"- {item}")
    except ModelLoadError:
        st.info("Model metadata limitations could not be loaded.")
