"""Streamlit AppTest smoke tests across all 7 navigation pages (empty and populated states)."""

from pathlib import Path

from streamlit.testing.v1 import AppTest

from src.config import SAMPLES_DIR
from src.pipeline import run_analysis_pipeline

APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")


def test_app_renders_all_pages_empty_and_populated() -> None:
    at = AppTest.from_file(APP_PATH, default_timeout=20)
    at.run()
    assert not at.exception

    pages = [
        "Overview",
        "Log Analyzer",
        "Security Dashboard",
        "Attack Investigation",
        "Model Intelligence",
        "Reports & Export",
        "About & Docs",
    ]
    for page in pages:
        at.session_state["current_page"] = page
        at.run()
        assert not at.exception, f"Exception on empty page {page}: {at.exception}"

    # Now populate session_state with real analysis results from sample_logs.jsonl
    sample_bytes = (SAMPLES_DIR / "sample_logs.jsonl").read_bytes()
    result = run_analysis_pipeline(sample_bytes, filename="sample_logs.jsonl")
    at.session_state["analysis_result"] = result

    for page in pages:
        at.session_state["current_page"] = page
        at.run()
        assert not at.exception, f"Exception on populated page {page}: {at.exception}"
