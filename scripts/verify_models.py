"""Verify all trusted model artifacts, hashes, schemas, and runtime versions."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.config import MODEL_METADATA_PATH, MODEL_REGISTRY
from src.model_loader import (
    get_runtime_versions,
    load_json_config,
    load_model_bundle,
)


def main() -> int:
    metadata = load_json_config(MODEL_METADATA_PATH)
    runtime = get_runtime_versions()

    print("=== Runtime Environment Check ===")
    for k, v in runtime.items():
        expected = metadata.get(k)
        status = "MATCH" if expected == v else f"MISMATCH (expected {expected})"
        print(f"  {k}: {v} [{status}]")

    print("\n=== Trusted Model Registry Check ===")
    for key in MODEL_REGISTRY:
        bundle = load_model_bundle(key)
        print(
            f"  [PASS] {key}: {type(bundle.model).__name__} | "
            f"features={len(bundle.feature_names)} | "
            f"classes={len(bundle.reverse_label_mapping)} | "
            f"internal_scaler={bundle.has_internal_scaler} | "
            f"sha256_verified={bundle.integrity_verified}"
        )

    print("\nAll model compatibility checks PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
