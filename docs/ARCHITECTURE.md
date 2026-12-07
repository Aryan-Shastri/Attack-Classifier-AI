# Architecture — Sentinel AI

## Overview

Sentinel AI is a modular monolithic Streamlit application built on top of the verified Python ML pipeline extracted from `notebooks/10_Automated_Log_Processing_Pipeline.ipynb`.

## Data & Inference Flow

1. **Upload & Validation (`src/log_parser.py`, `src/security.py`)**: Enforces a 20 MiB upload limit, UTF-8 decoding, record length & JSON nesting depth bounds, and detects supported formats (`cj.log`/JSONL, JSON Array, 8-column CSV). Rejected records are counted and summarized.
2. **Data Cleaning (`src/data_cleaner.py`)**: Normalizes text fields, parses timestamps, validates IPv4/IPv6 addresses and TCP/UDP ports, and flags duplicate raw records.
3. **Feature Engineering (`src/feature_engineering.py`)**: Computes temporal features (`hour`, `day_of_week`, `is_weekend`), chronological per-IP behavioral features (`request_count_so_far`, `time_gap_seconds` sorted by `["timestamp", "record_id"]`), and payload features (`payload_length`, `payload_entropy`, `has_payload`, `user_agent_length`, `has_user_agent`, `has_secondary_ip`).
4. **Preprocessing (`src/preprocessing.py`)**: Applies `time_gap_missing`, fills missing `time_gap_seconds` with `median_time_gap` (`0.0`), and applies `np.log1p` to configured log features.
5. **Model Loading & Inference (`src/model_loader.py`, `src/classifier.py`)**: Loads allowlisted local `.joblib` models from `models/`, verifies SHA-256 hashes, validates `n_features_in_`, `feature_names_in_`, and `classes_`, runs `predict()` and `predict_proba()`, and attaches `needs_review` and `review_priority` indicators.
6. **Presentation & Export (`views/`, `src/analytics.py`, `src/reporting.py`)**: Renders 7 explicit navigation views in `app.py` and generates formula-safe CSV, JSON, and XSS-safe HTML reports.
