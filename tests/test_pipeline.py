"""End-to-end pipeline functional tests."""

from src.config import SAMPLES_DIR
from src.pipeline import run_analysis_pipeline


def test_end_to_end_sample_pipeline() -> None:
    sample_bytes = (SAMPLES_DIR / "sample_logs.jsonl").read_bytes()
    res1 = run_analysis_pipeline(sample_bytes, filename="sample_logs.jsonl")
    res2 = run_analysis_pipeline(sample_bytes, filename="sample_logs.jsonl")

    assert res1.validation.classifiable_records == 12
    assert res1.validation.rejected_total_records == 0
    assert res1.analysis_id != res2.analysis_id
    assert res1.events_df["predicted_label"].equals(res2.events_df["predicted_label"])
    assert res1.timings["total_seconds"] > 0
    assert res1.throughput_rps > 0
