"""Functional and edge-case tests for src.log_parser."""

import json

import pytest

from src.exceptions import LogParsingError, ValidationError
from src.log_parser import parse_uploaded_bytes


def test_parse_valid_cj_jsonl() -> None:
    line = '[null,null,"2026-01-15 09:00:01","198.51.100.10","80","Mozilla/5.0","en",null]\n'
    res = parse_uploaded_bytes(line.encode("utf-8"), filename="test.log")
    assert res.detected_format == "JSON Lines / cj.log"
    assert res.parsed_count == 1
    assert res.rejected_count == 0


def test_parse_valid_json_array() -> None:
    payload = [
        [None, None, "2026-01-15 09:00:01", "198.51.100.10", "80", "Mozilla/5.0", "en", None],
        ["../../etc/passwd", None, "2026-01-15 09:00:02", "198.51.100.11", "443", "curl/8.0", "en", None],
    ]
    res = parse_uploaded_bytes(json.dumps(payload).encode("utf-8"), filename="logs.json")
    assert res.detected_format == "JSON Array"
    assert res.parsed_count == 2


def test_parse_valid_csv() -> None:
    csv_text = (
        "field_0,field_1,timestamp,ip_address,possible_port,user_agent,language,secondary_ip\n"
        '"", "",2026-01-15 09:00:01,198.51.100.10,80,Mozilla/5.0,en,\n'
    )
    res = parse_uploaded_bytes(csv_text.encode("utf-8"), filename="logs.csv")
    assert res.detected_format == "CSV"
    assert res.parsed_count == 1


def test_empty_file_raises_validation_error() -> None:
    with pytest.raises(ValidationError):
        parse_uploaded_bytes(b"", filename="empty.log")


def test_unsupported_format_raises_parsing_error() -> None:
    with pytest.raises(LogParsingError):
        parse_uploaded_bytes(b"Jan 15 09:00:01 host sshd[123]: Failed password", filename="syslog.log")


def test_invalid_csv_schema_raises_validation_error() -> None:
    with pytest.raises(ValidationError):
        parse_uploaded_bytes(b"col_a,col_b\n1,2\n", filename="bad.csv")


def test_malformed_json_line_tracked_as_rejected() -> None:
    data = (
        b'[null,null,"2026-01-15 09:00:01","198.51.100.10","80","Mozilla/5.0","en",null]\n'
        b'{bad json\n'
    )
    res = parse_uploaded_bytes(data, filename="mixed.jsonl")
    assert res.parsed_count == 1
    assert res.rejected_count == 1
    assert len(res.rejection_reasons) == 1


def test_oversized_file_rejected() -> None:
    with pytest.raises(ValidationError):
        parse_uploaded_bytes(b"x" * 1024, filename="big.log", max_upload_bytes=100)


def test_record_limit_truncation_flagged() -> None:
    line = '[null,null,"2026-01-15 09:00:01","198.51.100.10","80","Mozilla/5.0","en",null]\n'
    res = parse_uploaded_bytes((line * 5).encode("utf-8"), filename="five.log", max_records=3)
    assert res.parsed_count == 3
    assert res.truncated_at_limit is True
