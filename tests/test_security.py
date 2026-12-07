"""Security control tests: traversal, XSS escaping, CSV formula injection, JSON depth, model allowlist."""

import json

import pandas as pd
import pytest

from src.exceptions import LogParsingError, ModelLoadError, ValidationError
from src.log_parser import parse_uploaded_bytes
from src.model_loader import load_model_bundle
from src.reporting import prepare_export_dataframe
from src.security import (
    check_json_depth,
    escape_html,
    sanitize_csv_cell,
    sanitize_filename,
)


def test_sanitize_filename_blocks_traversal() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\windows\\system32\\cmd.exe") == "cmd.exe"
    assert sanitize_filename("") == "uploaded_logs.log"


def test_escape_html_neutralizes_scripts() -> None:
    escaped = escape_html('<script>alert("xss")</script>')
    assert "<script>" not in escaped
    assert "&lt;script&gt;" in escaped


def test_csv_formula_injection_neutralized() -> None:
    for payload in ["=CMD|'/C calc'!A0", "+1+1", "-2+3", "@SUM(1,2)"]:
        safe = sanitize_csv_cell(payload)
        assert safe.startswith("'")


def test_excessive_json_nesting_rejected() -> None:
    nested: object = "x"
    for _ in range(15):
        nested = [nested]
    with pytest.raises(ValidationError):
        check_json_depth(nested, max_depth=10)

    record = [nested, None, "2026-01-15 09:00:01", "198.51.100.10", "80", "UA", "en", None]
    raw = (json.dumps(record) + "\n").encode("utf-8")
    res_err = False
    try:
        res = parse_uploaded_bytes(raw, filename="deep.jsonl")
        assert res.parsed_count == 0
    except (LogParsingError, ValidationError):
        res_err = True
    assert res_err


def test_untrusted_model_key_rejected() -> None:
    with pytest.raises(ModelLoadError):
        load_model_bundle("user_uploaded_evil.joblib")


def test_export_excludes_raw_payload_by_default() -> None:
    df = pd.DataFrame(
        [
            {
                "record_id": 0,
                "timestamp": "2026-01-15 09:00:01",
                "ip_address": "198.51.100.10",
                "predicted_label": "sqli",
                "display_category": "SQL Injection",
                "raw_payload": "=HYPERLINK(\"http://evil\")",
                "user_agent": "sqlmap",
                "secondary_ip": "",
            }
        ]
    )
    default_df = prepare_export_dataframe(df, include_sensitive=False)
    assert "raw_payload" not in default_df.columns
    assert "user_agent" not in default_df.columns

    with_sens = prepare_export_dataframe(df, include_sensitive=True)
    assert "raw_payload" in with_sens.columns
    assert str(with_sens.loc[0, "raw_payload"]).startswith("'")
