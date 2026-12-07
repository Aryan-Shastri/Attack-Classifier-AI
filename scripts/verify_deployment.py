"""Verify deployment readiness for Streamlit Community Cloud and Linux runtimes."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.config import MODEL_REGISTRY, MODELS_DIR

REQUIRED_FILES = [
    "app.py",
    "requirements.txt",
    "requirements-dev.txt",
    "README.md",
    ".gitignore",
    ".streamlit/config.toml",
    "assets/styles.css",
    "assets/logo.svg",
    "models/model_metadata.json",
    "models/preprocessing_config.json",
    "samples/sample_logs.jsonl",
]


def main() -> int:
    print("=== Checking Required Deployment Files ===")
    for rel in REQUIRED_FILES:
        p = ROOT / rel
        assert p.is_file() and p.stat().st_size > 0, f"Missing or empty: {rel}"
        print(f"  [PASS] {rel}")

    print("\n=== Checking Model Artifact Sizes ===")
    total_mb = 0.0
    for spec in MODEL_REGISTRY.values():
        mp = MODELS_DIR / spec["filename"]
        assert mp.is_file(), f"Missing model artifact: {spec['filename']}"
        mb = mp.stat().st_size / (1024 ** 2)
        total_mb += mb
        print(f"  [PASS] {spec['filename']}: {mb:.3f} MiB")
    print(f"  Total model artifacts: {total_mb:.3f} MiB")

    print("\n=== Checking for Hardcoded Windows Paths in App Code ===")
    win_path_re = re.compile(r"[A-Za-z]:\\\\|C:/Users/")
    for folder in ["src", "views"]:
        for py_file in (ROOT / folder).glob("*.py"):
            text = py_file.read_text(encoding="utf-8")
            assert not win_path_re.search(text), f"Hardcoded Windows path in {py_file}"
    assert not win_path_re.search((ROOT / "app.py").read_text(encoding="utf-8"))
    print("  [PASS] No hardcoded Windows filesystem paths in app.py, src/, or views/.")

    print("\nDeployment readiness check PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
