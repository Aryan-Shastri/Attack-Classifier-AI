"""Aggregated security analytics and KPI calculations from actual analysis results."""

from __future__ import annotations

from typing import Any

import pandas as pd

from src.config import CATEGORY_DISPLAY_NAMES
from src.pipeline import AnalysisResult


def compute_dashboard_kpis(result: AnalysisResult) -> dict[str, Any]:
    """Compute summary KPIs from actual classified events."""
    df = result.events_df
    val = result.validation

    total_classified = len(df)
    unknown_count = int((df["predicted_label"] == "unknown").sum())
    recognized_attack_count = total_classified - unknown_count
    unique_ips = int(df["ip_address"].nunique()) if not df.empty else 0
    needs_review_count = int(df["needs_review"].sum()) if "needs_review" in df.columns else 0
    high_priority_count = (
        int((df["review_priority"] == "High-Priority Review").sum())
        if "review_priority" in df.columns
        else 0
    )

    if not df.empty:
        top_label = str(df["predicted_label"].value_counts().idxmax())
        top_category = CATEGORY_DISPLAY_NAMES.get(top_label, top_label)
        top_category_count = int(df["predicted_label"].value_counts().iloc[0])
    else:
        top_category = "N/A"
        top_category_count = 0

    return {
        "total_processed": val.parsed_records,
        "classified_records": total_classified,
        "rejected_records": val.rejected_total_records,
        "recognized_attack_predictions": recognized_attack_count,
        "unknown_predictions": unknown_count,
        "unique_source_ips": unique_ips,
        "top_category": top_category,
        "top_category_count": top_category_count,
        "needs_review_count": needs_review_count,
        "high_priority_count": high_priority_count,
        "processing_seconds": result.timings["total_seconds"],
        "throughput_rps": result.throughput_rps,
    }


def compute_category_summary(events_df: pd.DataFrame) -> pd.DataFrame:
    """Compute attack-category counts and percentages."""
    if events_df.empty:
        return pd.DataFrame(
            columns=["predicted_label", "display_category", "count", "percentage"]
        )
    counts = events_df["predicted_label"].value_counts()
    total = len(events_df)
    summary = pd.DataFrame(
        {
            "predicted_label": counts.index,
            "display_category": [
                CATEGORY_DISPLAY_NAMES.get(str(lbl), str(lbl)) for lbl in counts.index
            ],
            "count": counts.values,
            "percentage": (counts.values / total * 100.0).round(2),
        }
    )
    return summary.reset_index(drop=True)
