# Validation Report — Sentinel AI

All checks below were executed against the actual workspace and Python `3.12.10` runtime.

## 1. Model Compatibility (`scripts/verify_models.py`)

- **Status:** PASSED
- **Runtime Match:** Python `3.12.10`, Pandas `3.1.2`, NumPy `2.5.5`, Scikit-learn `1.9.1`, Joblib `1.6.0` — all match `models/model_metadata.json`.
- **SHA-256 Integrity:** Verified for `models/preprocessing_config.json` and `models/random_forest_extended.joblib`.
- **All 6 Models Verified:**
  - `random_forest_extended.joblib` (12 features, 7 classes)
  - `decision_tree_extended.joblib` (12 features, 7 classes)
  - `logistic_regression_extended.joblib` (`Pipeline` with `StandardScaler`, 12 features, 7 classes)
  - `random_forest_baseline.joblib` (7 features, 7 classes)
  - `decision_tree_baseline.joblib` (7 features, 7 classes)
  - `logistic_regression_baseline.joblib` (`Pipeline` with `StandardScaler`, 7 features, 7 classes)

## 2. Pipeline Reproducibility (`scripts/verify_pipeline.py`)

- **Temporal Test Feature Equality:** PASSED (`426,460 x 12` matrix matches `data/ml_test_extended.csv` within `rtol=1e-9, atol=1e-10`).
- **Temporal Test Accuracy:** PASSED (`420,014 / 426,460` correct, `6,446` incorrect, `98.4885%` accuracy).
- **10,000-Record End-to-End Consistency:** PASSED (`10,000 / 10,000` predictions match `outputs/automated_attack_predictions.csv` in `0.4813s`, `20,778.01 records/s`).

## 3. Automated Functional, Security & UI Suite (`pytest`)

- **Status:** PASSED (`25 / 25` tests passed in `8.13s`).
- **Coverage:** Multi-format parsing, schema errors, IP/port/timestamp cleaning, chronological behavioral features, `log1p` preprocessing, all 6 models inference, low-confidence review flagging, path traversal, HTML/XSS escaping, CSV formula injection, JSON depth limit, untrusted model rejection, and Streamlit `AppTest` across all 7 pages (empty and populated states).

## 4. Linting & Deployment Readiness

- **Ruff (`ruff check src views app.py tests scripts`):** PASSED (`All checks passed!`).
- **Deployment Check (`scripts/verify_deployment.py`):** PASSED (Total model artifacts: `3.944 MiB`; zero hardcoded Windows paths).
