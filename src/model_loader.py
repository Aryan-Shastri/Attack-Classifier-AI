"""Trusted local model and configuration loader with integrity verification."""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn

from src.config import (
    DEFAULT_MODEL_KEY,
    MODEL_METADATA_PATH,
    MODEL_REGISTRY,
    MODELS_DIR,
    PREPROCESSING_CONFIG_PATH,
)
from src.exceptions import ModelLoadError


@dataclass(frozen=True)
class LoadedModelBundle:
    """Immutable bundle of a verified local model and its configuration."""

    model_key: str
    display_name: str
    model: Any
    feature_set: str
    feature_names: list[str]
    log_features: list[str]
    median_time_gap: float
    scaling_applied: bool
    has_internal_scaler: bool
    label_mapping: dict[str, int]
    reverse_label_mapping: dict[int, str]
    metadata: dict[str, Any]
    preprocessing_config: dict[str, Any]
    integrity_verified: bool


def load_json_config(path: Path) -> dict[str, Any]:
    """Load a JSON configuration file from the trusted models directory."""
    if not path.is_file():
        raise ModelLoadError(f"Required configuration file not found: {path.name}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ModelLoadError(f"Failed to read configuration '{path.name}': {exc}") from exc


def get_runtime_versions() -> dict[str, str]:
    """Return current Python and ML dependency versions."""
    return {
        "python_version": sys.version.split()[0],
        "pandas_version": pd.__version__,
        "numpy_version": np.__version__,
        "sklearn_version": sklearn.__version__,
        "joblib_version": joblib.__version__,
    }


def verify_artifact_sha256(path: Path, expected_hash: str | None) -> bool:
    """Verify SHA-256 hash of a trusted artifact when an expected hash is recorded."""
    if not expected_hash:
        return False
    actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    return actual_hash == expected_hash


def get_available_models() -> list[dict[str, Any]]:
    """Return availability status for all allowlisted models in MODEL_REGISTRY."""
    results = []
    for key, info in MODEL_REGISTRY.items():
        model_path = MODELS_DIR / info["filename"]
        exists = model_path.is_file()
        size_mib = round(model_path.stat().st_size / (1024 ** 2), 3) if exists else 0.0
        results.append(
            {
                "key": key,
                "display_name": info["display_name"],
                "filename": info["filename"],
                "feature_set": info["feature_set"],
                "expected_features": info["expected_features"],
                "is_default": info["is_default"],
                "available": exists,
                "size_mib": size_mib,
            }
        )
    return results


def load_model_bundle(model_key: str = DEFAULT_MODEL_KEY) -> LoadedModelBundle:
    """Load an allowlisted local model and its preprocessing configuration."""
    if model_key not in MODEL_REGISTRY:
        raise ModelLoadError(f"Model '{model_key}' is not in the allowlisted model registry.")

    spec = MODEL_REGISTRY[model_key]
    model_path = (MODELS_DIR / spec["filename"]).resolve()

    # Ensure path stays strictly inside MODELS_DIR
    if model_path.parent != MODELS_DIR.resolve():
        raise ModelLoadError("Invalid model path outside trusted models directory.")
    if not model_path.is_file():
        raise ModelLoadError(f"Model artifact not found: {spec['filename']}")

    metadata = load_json_config(MODEL_METADATA_PATH)
    preproc = load_json_config(PREPROCESSING_CONFIG_PATH)

    # Verify preprocessing config integrity against metadata
    config_ok = verify_artifact_sha256(
        PREPROCESSING_CONFIG_PATH,
        metadata.get("preprocessing_sha256"),
    )
    if not config_ok:
        raise ModelLoadError("Preprocessing configuration SHA-256 verification failed.")

    # Verify default candidate model hash against metadata
    integrity_verified = config_ok
    if model_key == DEFAULT_MODEL_KEY:
        model_ok = verify_artifact_sha256(model_path, metadata.get("model_sha256"))
        if not model_ok:
            raise ModelLoadError("Default model SHA-256 integrity verification failed.")
        integrity_verified = True

    try:
        model = joblib.load(model_path)
    except Exception as exc:
        raise ModelLoadError(f"Failed to load model '{spec['filename']}': {exc}") from exc

    if spec["feature_set"] == "extended":
        feature_names = list(preproc["extended_features"])
        log_features = list(preproc["extended_log_features"])
    else:
        feature_names = list(preproc["behavioral_features"])
        log_features = list(preproc["behavioral_log_features"])

    if getattr(model, "n_features_in_", None) != len(feature_names):
        raise ModelLoadError(
            f"Model '{spec['filename']}' expects {getattr(model, 'n_features_in_', '?')} features, "
            f"but configuration defines {len(feature_names)}."
        )

    if hasattr(model, "feature_names_in_") and list(model.feature_names_in_) != feature_names:
        raise ModelLoadError(
            f"Model '{spec['filename']}' feature_names_in_ does not match preprocessing configuration."
        )

    label_mapping = {str(k): int(v) for k, v in preproc["label_mapping"].items()}
    reverse_label_mapping = {int(v): str(k) for k, v in label_mapping.items()}

    if hasattr(model, "classes_") and {int(c) for c in model.classes_} != set(reverse_label_mapping):
        raise ModelLoadError(
            f"Model '{spec['filename']}' classes_ do not match configured label mapping."
        )

    return LoadedModelBundle(
        model_key=model_key,
        display_name=spec["display_name"],
        model=model,
        feature_set=spec["feature_set"],
        feature_names=feature_names,
        log_features=log_features,
        median_time_gap=float(preproc.get("median_time_gap", 0.0)),
        scaling_applied=bool(preproc.get("scaling_applied", False)),
        has_internal_scaler=bool(spec["has_internal_scaler"]),
        label_mapping=label_mapping,
        reverse_label_mapping=reverse_label_mapping,
        metadata=metadata,
        preprocessing_config=preproc,
        integrity_verified=integrity_verified,
    )
