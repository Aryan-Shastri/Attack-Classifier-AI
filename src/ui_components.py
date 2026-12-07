"""Reusable Streamlit UI components, Plotly dark theme helpers, and model caching."""

from __future__ import annotations

from typing import Any

import plotly.graph_objects as go
import streamlit as st

from src.config import ASSETS_DIR, COLORS
from src.model_loader import LoadedModelBundle, load_model_bundle
from src.security import escape_html


def inject_styles() -> None:
    """Load scoped application CSS from assets/styles.css."""
    css_path = ASSETS_DIR / "styles.css"
    if css_path.is_file():
        css = css_path.read_text(encoding="utf-8")
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


@st.cache_resource(show_spinner="Loading trusted classification model...")
def get_cached_model_bundle(model_key: str) -> LoadedModelBundle:
    """Cache only trusted local model artifacts and read-only configuration."""
    return load_model_bundle(model_key)


def render_hero(title: str, subtitle: str) -> None:
    """Render a clean SOC-style page header."""
    st.markdown(
        f"""
        <div class="sentinel-hero">
            <div class="sentinel-hero-title">{escape_html(title)}</div>
            <p class="sentinel-hero-subtitle">{escape_html(subtitle)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(
    label: str,
    value: str,
    sub: str = "",
    accent: str = COLORS["accent_primary"],
) -> None:
    """Render a dark-mode KPI card with safe HTML escaping."""
    sub_html = f'<div class="sentinel-kpi-sub">{escape_html(sub)}</div>' if sub else ""
    st.markdown(
        f"""
        <div class="sentinel-kpi" style="border-top-color: {escape_html(accent)};">
            <div class="sentinel-kpi-label">{escape_html(label)}</div>
            <div class="sentinel-kpi-value">{escape_html(value)}</div>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def priority_badge_html(priority: str) -> str:
    """Return an HTML badge for an indicative review priority."""
    if "High-Priority" in priority:
        cls = "sentinel-badge-high"
    elif "Elevated" in priority:
        cls = "sentinel-badge-elevated"
    elif "Contextual" in priority:
        cls = "sentinel-badge-contextual"
    else:
        cls = "sentinel-badge-unknown"
    return f'<span class="sentinel-badge {cls}">{escape_html(priority)}</span>'


def render_empty_state(
    title: str,
    message: str,
    button_label: str | None = None,
    target_page: str | None = None,
    key: str = "empty_cta",
) -> None:
    """Render a clear empty state when no log analysis has been run yet."""
    st.markdown(
        f"""
        <div class="sentinel-card">
            <h3 style="margin-top:0; color:#F1F5F9;">{escape_html(title)}</h3>
            <p style="color:#94A3B8; margin-bottom:0;">{escape_html(message)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if button_label and target_page and st.button(button_label, type="primary", key=key):
        st.session_state["current_page"] = target_page
        st.rerun()


def apply_plotly_theme(
    fig: go.Figure,
    title: str = "",
    height: int = 360,
    xaxis_title: str = "",
    yaxis_title: str = "",
) -> go.Figure:
    """Apply consistent dark-mode SOC styling to any Plotly figure."""
    fig.update_layout(
        title={"text": title, "font": {"size": 15, "color": COLORS["text_primary"]}},
        height=height,
        paper_bgcolor=COLORS["bg_card"],
        plot_bgcolor=COLORS["bg_card"],
        font={"color": COLORS["text_primary"], "size": 12},
        margin={"l": 48, "r": 24, "t": 48, "b": 48},
        xaxis={
            "title": xaxis_title,
            "gridcolor": COLORS["border"],
            "zerolinecolor": COLORS["border"],
            "tickfont": {"color": COLORS["text_secondary"]},
        },
        yaxis={
            "title": yaxis_title,
            "gridcolor": COLORS["border"],
            "zerolinecolor": COLORS["border"],
            "tickfont": {"color": COLORS["text_secondary"]},
        },
        legend={
            "bgcolor": "rgba(0,0,0,0)",
            "font": {"color": COLORS["text_secondary"]},
        },
    )
    return fig


def clear_analysis_session() -> None:
    """Remove session-held analysis data and reset uploader state."""
    for key in ["analysis_result", "selected_event_id"]:
        st.session_state.pop(key, None)
    st.session_state["uploader_nonce"] = st.session_state.get("uploader_nonce", 0) + 1


def format_bytes(num_bytes: int) -> str:
    """Format byte count into human-readable KiB/MiB string."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 ** 2:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes / (1024 ** 2):.2f} MiB"


def get_active_result() -> Any | None:
    """Return the current session's AnalysisResult if present."""
    return st.session_state.get("analysis_result")
