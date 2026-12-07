"""Sentinel AI — Cybersecurity Log Intelligence (Main Streamlit Entrypoint)."""

from __future__ import annotations

import streamlit as st

from src.config import APP_NAME, APP_SUBTITLE, ASSETS_DIR
from src.ui_components import clear_analysis_session, get_active_result, inject_styles
from views import (
    about,
    attack_investigation,
    log_analyzer,
    model_intelligence,
    overview,
    reports,
    security_dashboard,
)

st.set_page_config(
    page_title=f"{APP_NAME} — {APP_SUBTITLE}",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

PAGES = {
    "Overview": overview.render,
    "Log Analyzer": log_analyzer.render,
    "Security Dashboard": security_dashboard.render,
    "Attack Investigation": attack_investigation.render,
    "Model Intelligence": model_intelligence.render,
    "Reports & Export": reports.render,
    "About & Docs": about.render,
}


def main() -> None:
    inject_styles()

    if "current_page" not in st.session_state or st.session_state["current_page"] not in PAGES:
        st.session_state["current_page"] = "Overview"

    with st.sidebar:
        logo_path = ASSETS_DIR / "logo.svg"
        if logo_path.is_file():
            st.image(str(logo_path), width=48)
        st.markdown(f"### {APP_NAME}")
        st.caption(APP_SUBTITLE)
        st.divider()

        page_names = list(PAGES.keys())
        current_idx = page_names.index(st.session_state["current_page"])
        selected = st.radio(
            "Navigation",
            options=page_names,
            index=current_idx,
            label_visibility="collapsed",
        )
        if selected != st.session_state["current_page"]:
            st.session_state["current_page"] = selected
            st.rerun()

        st.divider()
        active = get_active_result()
        if active is not None:
            st.markdown("**Active Analysis**")
            st.caption(
                f"ID: `{active.analysis_id}`\n\n"
                f"File: `{active.validation.filename}`\n\n"
                f"Classified: `{active.validation.classifiable_records:,}`"
            )
            if st.button("Clear Session Data", width="stretch", key="sidebar_clear_btn"):
                clear_analysis_session()
                st.rerun()
        else:
            st.caption("No active analysis in session.")

    PAGES[st.session_state["current_page"]]()


if __name__ == "__main__":
    main()
