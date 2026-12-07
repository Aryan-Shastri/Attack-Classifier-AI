"""Verify preprocessing, temporal test accuracy, and 10k end-to-end pipeline consistency."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.config import DEFAULT_MODEL_KEY
from src.model_loader import load_model_bundle
from src.pipeline import automated_log_pipeline
from src.preprocessing import preprocess_features


def verify_temporal_test_reproducibility() -> None:
    data_dir = ROOT / "data"
    raw_test_path = data_dir / "test_dataset.csv"
    proc_test_path = data_dir / "ml_test_extended.csv"

    if not raw_test_path.is_file() or not proc_test_path.is_file():
        print("[SKIP] Temporal test datasets not found locally.")
        return

    bundle = load_model_bundle(DEFAULT_MODEL_KEY)

    raw_df = pd.read_csv(raw_test_path, dtype={"record_id": str}, low_memory=False)
    proc_df = pd.read_csv(proc_test_path, dtype={"record_id": str})

    actual_X = preprocess_features(
        raw_df,
        feature_names=bundle.feature_names,
        log_features=bundle.log_features,
        median_time_gap=bundle.median_time_gap,
    )
    actual_X.index = raw_df["record_id"]

    expected_X = proc_df.set_index("record_id").loc[actual_X.index, bundle.feature_names]
    assert actual_X.shape == (426460, 12), f"Unexpected shape: {actual_X.shape}"

    np.testing.assert_allclose(
        actual_X.to_numpy(dtype=float),
        expected_X.to_numpy(dtype=float),
        rtol=1e-9,
        atol=1e-10,
    )
    print("[PASS] Preprocessing feature equality on 426,460 x 12 temporal test set.")

    preds = bundle.model.predict(actual_X[bundle.feature_names])
    y_true = proc_df.set_index("record_id").loc[actual_X.index, "label_encoded"].to_numpy(dtype=int)

    correct = int((preds == y_true).sum())
    incorrect = len(y_true) - correct
    acc = accuracy_score(y_true, preds)

    assert len(preds) == 426460
    assert correct == 420014, f"Expected 420014 correct, got {correct}"
    assert incorrect == 6446, f"Expected 6446 incorrect, got {incorrect}"
    print(
        f"[PASS] Temporal test reproducibility: {correct}/{len(y_true)} correct "
        f"({incorrect} incorrect, accuracy={acc * 100:.4f}%)."
    )


def verify_10k_end_to_end_pipeline() -> None:
    raw_log = ROOT / "data" / "cj.log"
    ref_preds_path = ROOT / "outputs" / "automated_attack_predictions.csv"

    if not raw_log.is_file() or not ref_preds_path.is_file():
        print("[SKIP] Reference cj.log or automated_attack_predictions.csv not found.")
        return

    t0 = time.perf_counter()
    actual = automated_log_pipeline(raw_log, limit=10_000, model_key=DEFAULT_MODEL_KEY)
    elapsed = time.perf_counter() - t0

    expected = pd.read_csv(ref_preds_path, dtype={"record_id": str})
    actual_idx = actual.copy()
    actual_idx["record_id"] = actual_idx["record_id"].astype(str)
    actual_idx = actual_idx.set_index("record_id")
    expected_idx = expected.set_index("record_id").loc[actual_idx.index]

    assert len(actual_idx) == 10_000
    assert actual_idx["predicted_label"].equals(expected_idx["predicted_label"])
    assert actual_idx["predicted_label_encoded"].equals(expected_idx["predicted_label_encoded"])
    np.testing.assert_allclose(
        actual_idx["prediction_probability"].to_numpy(dtype=float),
        expected_idx["prediction_probability"].to_numpy(dtype=float),
        rtol=1e-9,
        atol=1e-10,
    )
    print(
        f"[PASS] End-to-end 10,000-record pipeline consistency: 10000/10000 matching predictions "
        f"in {elapsed:.4f}s ({10000 / elapsed:.2f} rec/s)."
    )


def main() -> int:
    verify_temporal_test_reproducibility()
    verify_10k_end_to_end_pipeline()
    print("\nAll pipeline reproducibility checks PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
