# Sentinel AI — Cybersecurity Log Intelligence

An interactive, reproducible Streamlit web application built from the **Classification of Attacks using AI** machine learning project (Practicals 1–10).

## Features

- **7-Page SOC-Inspired Dark-Mode Interface:** Overview, Log Analyzer, Security Dashboard, Attack Investigation, Model Intelligence, Reports & Export, and About & Docs.
- **Verified ML Pipeline:** Reproduces Practical 10's exact parsing, cleaning, chronological per-IP behavioral features, payload Shannon entropy, `log1p` preprocessing, and inference.
- **6 Trusted Local Models:** Defaults to `Random Forest — Extended` (12 features, 73.86% historical Macro F1) with support for Decision Tree and Logistic Regression (Extended & Baseline).
- **Security Controls:** 20 MiB upload cap, record limits, JSON depth & length guards, allowlisted SHA-256-verified models, session isolation, HTML escaping, and CSV formula-injection neutralization.

## Repository Structure

```text
Classification of Attacks using AI/
├── app.py                     # Main Streamlit entrypoint
├── requirements.txt           # Pinned runtime dependencies
├── requirements-dev.txt       # Development & test dependencies
├── .streamlit/config.toml     # Dark theme & 20 MiB upload / XSRF config
├── assets/                    # Scoped CSS and SVG logo
├── views/                     # 7 Streamlit page modules
├── src/                       # Modular parsing, cleaning, features, inference, reporting
├── models/                    # 6 trained .joblib models + config & metadata
├── notebooks/                 # Original 10 practical notebooks (preserved)
├── outputs/                   # Saved evaluation summaries and figures (preserved)
├── samples/                   # Synthetic 12-record demonstration log file
├── scripts/                   # Model, pipeline, and deployment verification scripts
├── tests/                     # 25 Pytest functional, security, and AppTest tests
└── docs/                      # Architecture, Model Card, Security, Deployment, Validation
```

## Local Execution (Windows PowerShell)

```powershell
py -3.12 -m pip install -r requirements.txt
py -3.12 -m streamlit run app.py
```

## Verification & Testing

```powershell
py -3.12 scripts/verify_models.py
py -3.12 scripts/verify_pipeline.py
py -3.12 scripts/verify_deployment.py
py -3.12 -m pytest -v
py -3.12 -m ruff check src views app.py tests scripts
```

## Known Limitations

- Training labels were generated using rule-based weak supervision rather than independently confirmed SOC incidents.
- `unknown` is **not** verified benign traffic.
- `code_injection` and `xss` had 0 records in the temporal test split, and `sqli` had 1 record.
- `predict_proba()` outputs are uncalibrated model scores, not detection accuracy.

See [docs/MODEL_CARD.md](docs/MODEL_CARD.md), [docs/SECURITY.md](docs/SECURITY.md), and [docs/VALIDATION_REPORT.md](docs/VALIDATION_REPORT.md) for full details.
