"""Page 7 — About and Documentation: Project background, methodology, security, and deployment."""

from __future__ import annotations

import streamlit as st

from src.ui_components import render_hero


def render() -> None:
    render_hero(
        "About & Documentation",
        "Architecture, the 10 cybersecurity ML practicals, feature engineering, security controls, "
        "and deployment guidance for Sentinel AI.",
    )

    tab1, tab2, tab3, tab4 = st.tabs(
        [
            "Project & 10 Practicals",
            "ML & Feature Engineering",
            "Security & Privacy",
            "Execution & Deployment",
        ]
    )

    with tab1:
        st.subheader("Project Background")
        st.markdown(
            """
            **Classification of Attacks using AI** transforms ten structured cybersecurity machine learning
            practicals into an interactive, reproducible Streamlit web application (**Sentinel AI**).

            1. **Log Data Exploration** — Inspected raw `cj.log` structure (2,132,280 records).
            2. **Log Parsing and Structuring** — Parsed 8-field JSON records into `structured_logs.csv`.
            3. **Data Cleaning and Preprocessing** — Validated IPv4/IPv6 addresses, ports, timestamps, and duplicates.
            4. **Attack Labeling** — Applied rule-based weak supervision across 7 categories.
            5. **Feature Engineering** — Extracted temporal, per-IP behavioral, and payload Shannon entropy features.
            6. **Dataset Balancing** — Undersampled majority classes to 21,668 training records; preserved 426,460 temporal test records.
            7. **Data Wrangling** — Prepared 7-feature baseline and 12-feature extended ML matrices with `log1p` transforms.
            8. **Data Visualization & EDA** — Analyzed hourly/daily patterns, payload presence, and correlations.
            9. **ML-Based Attack Classification** — Evaluated Dummy, Logistic Regression, Decision Tree, and Random Forest models.
            10. **Automated Log Processing Pipeline** — Verified 100% end-to-end reproducibility on 10,000 raw records.
            """
        )

    with tab2:
        st.subheader("Extended Feature Set (12 Features)")
        st.markdown(
            """
            - **Temporal:** `hour`, `day_of_week`, `is_weekend`
            - **Behavioral (per-IP chronological):** `request_count_so_far` (`log1p`), `time_gap_seconds` (`log1p`), `time_gap_missing`, `has_secondary_ip`
            - **Payload & Client:** `payload_length` (`log1p`), `payload_entropy` (Shannon entropy), `has_payload`, `user_agent_length` (`log1p`), `has_user_agent`

            **Important Interpretation Rules:**
            - Original training labels were generated using classification rules, not independent SOC incident confirmation.
            - `unknown` is **not** verified benign or safe traffic.
            - `predict_proba()` outputs are uncalibrated model scores, not detection accuracy or CVSS severity.
            - `xss` and `code_injection` had 0 records in the temporal test split, and `sqli` had 1 record.
            """
        )

    with tab3:
        st.subheader("Security & Privacy Controls")
        st.markdown(
            """
            - **Untrusted Input Handling:** Every uploaded file, payload, and User-Agent is treated as untrusted data.
              No `eval()`, `exec()`, shell execution, or network calls are performed on log contents.
            - **Resource Limits:** 20 MiB upload limit, configurable record cap (default 100,000), record length and JSON depth bounds.
            - **Trusted Model Allowlist:** Only local `.joblib` artifacts in `models/` are loaded; user model uploads are disallowed.
              Default model and `preprocessing_config.json` are SHA-256 verified.
            - **Session Isolation:** Uploaded logs and predictions live only in `st.session_state` and are never shared across users or cached globally.
            - **Export Safety:** CSV exports neutralize formula-injection prefixes (`=`, `+`, `-`, `@`, `\\t`, `\\r`), and raw payloads are excluded by default.
            """
        )

    with tab4:
        st.subheader("Local Execution (Windows PowerShell)")
        st.code(
            "py -3.12 -m streamlit run app.py",
            language="powershell",
        )
        st.subheader("Running Automated Verification & Tests")
        st.code(
            "py -3.12 scripts/verify_models.py\n"
            "py -3.12 scripts/verify_pipeline.py\n"
            "py -3.12 -m pytest -q\n"
            "py -3.12 -m ruff check src views app.py tests scripts",
            language="powershell",
        )
        st.subheader("Streamlit Community Cloud Deployment")
        st.markdown(
            """
            1. Push the repository (excluding large `data/` files via `.gitignore`) to GitHub.
            2. In Streamlit Community Cloud, select **Python 3.12** and entrypoint `app.py`.
            3. Ensure `models/` and `outputs/` summary files are committed so all 6 models and historical metrics load cleanly.
            """
        )
