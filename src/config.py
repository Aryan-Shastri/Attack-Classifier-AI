"""Central configuration, constants, and design tokens for Sentinel AI."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = PROJECT_ROOT / "models"
OUTPUTS_DIR = PROJECT_ROOT / "outputs"
FIGURES_DIR = OUTPUTS_DIR / "figures"
SAMPLES_DIR = PROJECT_ROOT / "samples"
ASSETS_DIR = PROJECT_ROOT / "assets"

MODEL_METADATA_PATH = MODELS_DIR / "model_metadata.json"
PREPROCESSING_CONFIG_PATH = MODELS_DIR / "preprocessing_config.json"

APP_NAME = "Sentinel AI"
APP_SUBTITLE = "Cybersecurity Log Intelligence"
APP_VERSION = "1.0.0"

# Resource & security limits
MAX_UPLOAD_MB = 20
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
DEFAULT_MAX_RECORDS = 100_000
MAX_RECORD_CHARS = 65_536
MAX_JSON_DEPTH = 10
DEFAULT_CHUNK_SIZE = 10_000
DEFAULT_CONFIDENCE_THRESHOLD = 0.60

# Expected 8-column source schema from Practical 2 & Practical 10
LOG_COLUMNS = [
    "field_0",
    "field_1",
    "timestamp",
    "ip_address",
    "possible_port",
    "user_agent",
    "language",
    "secondary_ip",
]

# Human-readable attack category display names
CATEGORY_DISPLAY_NAMES = {
    "code_injection": "Code Injection",
    "command_injection": "Command Injection",
    "path_traversal": "Path Traversal",
    "reconnaissance": "Reconnaissance",
    "sqli": "SQL Injection",
    "unknown": "Unknown / Unclassified",
    "xss": "Cross-Site Scripting",
}

# Indicative triage priority levels (NOT CVSS scores or verified severity)
DEFAULT_REVIEW_PRIORITIES = {
    "code_injection": "High-Priority Review",
    "command_injection": "High-Priority Review",
    "sqli": "High-Priority Review",
    "path_traversal": "Elevated Review",
    "xss": "Elevated Review",
    "reconnaissance": "Contextual Review",
    "unknown": "Unclassified — Context Needed",
}

PRIORITY_ORDER = {
    "High-Priority Review": 1,
    "Elevated Review": 2,
    "Contextual Review": 3,
    "Unclassified — Context Needed": 4,
}

# Allowlisted local models (never load user-uploaded models)
MODEL_REGISTRY = {
    "random_forest_extended": {
        "display_name": "Random Forest — Extended (Default)",
        "filename": "random_forest_extended.joblib",
        "feature_set": "extended",
        "expected_features": 12,
        "has_internal_scaler": False,
        "is_default": True,
    },
    "decision_tree_extended": {
        "display_name": "Decision Tree — Extended",
        "filename": "decision_tree_extended.joblib",
        "feature_set": "extended",
        "expected_features": 12,
        "has_internal_scaler": False,
        "is_default": False,
    },
    "logistic_regression_extended": {
        "display_name": "Logistic Regression — Extended",
        "filename": "logistic_regression_extended.joblib",
        "feature_set": "extended",
        "expected_features": 12,
        "has_internal_scaler": True,
        "is_default": False,
    },
    "random_forest_baseline": {
        "display_name": "Random Forest — Baseline",
        "filename": "random_forest_baseline.joblib",
        "feature_set": "behavioral",
        "expected_features": 7,
        "has_internal_scaler": False,
        "is_default": False,
    },
    "decision_tree_baseline": {
        "display_name": "Decision Tree — Baseline",
        "filename": "decision_tree_baseline.joblib",
        "feature_set": "behavioral",
        "expected_features": 7,
        "has_internal_scaler": False,
        "is_default": False,
    },
    "logistic_regression_baseline": {
        "display_name": "Logistic Regression — Baseline",
        "filename": "logistic_regression_baseline.joblib",
        "feature_set": "behavioral",
        "expected_features": 7,
        "has_internal_scaler": True,
        "is_default": False,
    },
}

DEFAULT_MODEL_KEY = "random_forest_extended"

# Design system palette
COLORS = {
    "bg_app": "#080D17",
    "bg_sidebar": "#0C1320",
    "bg_card": "#111B2B",
    "bg_elevated": "#172337",
    "border": "#243247",
    "accent_primary": "#38BDF8",
    "accent_secondary": "#6366F1",
    "text_primary": "#F1F5F9",
    "text_secondary": "#94A3B8",
    "success": "#22C55E",
    "warning": "#F59E0B",
    "danger": "#EF4444",
    "unknown": "#64748B",
}

CATEGORY_COLORS = {
    "code_injection": "#EF4444",
    "command_injection": "#F97316",
    "sqli": "#F43F5E",
    "path_traversal": "#F59E0B",
    "xss": "#A855F7",
    "reconnaissance": "#38BDF8",
    "unknown": "#64748B",
}
