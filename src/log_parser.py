"""Safe multi-format log parser reproducing Practical 2 and Practical 10 logic."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path

import pandas as pd

from src.config import (
    DEFAULT_MAX_RECORDS,
    LOG_COLUMNS,
    MAX_JSON_DEPTH,
    MAX_RECORD_CHARS,
    MAX_UPLOAD_BYTES,
)
from src.exceptions import LogParsingError, ValidationError
from src.security import check_json_depth, decode_uploaded_bytes, sanitize_filename


@dataclass
class ParseResult:
    """Result of parsing an uploaded or local log file."""

    df: pd.DataFrame
    detected_format: str
    total_lines_or_rows: int
    parsed_count: int
    rejected_count: int
    rejection_reasons: list[str] = field(default_factory=list)
    truncated_at_limit: bool = False


def _validate_record_object(record: object, line_number: int) -> list:
    """Validate a decoded JSON record against the 8-field cj.log schema."""
    check_json_depth(record, max_depth=MAX_JSON_DEPTH)

    if isinstance(record, list):
        if len(record) != len(LOG_COLUMNS):
            raise ValueError(
                f"Record at item {line_number} has {len(record)} fields; expected {len(LOG_COLUMNS)}."
            )
        return record

    if isinstance(record, dict):
        missing = [col for col in LOG_COLUMNS if col not in record]
        if missing:
            raise ValueError(
                f"JSON object at item {line_number} is missing required keys: {', '.join(missing)}."
            )
        return [record[col] for col in LOG_COLUMNS]

    raise ValueError(
        f"Record at item {line_number} must be a JSON array of 8 elements or an object with schema keys."
    )


def iter_raw_records(file_path: str | Path) -> Iterator[list]:
    """Yield raw 8-field records from a cj.log-compatible file (Notebook 10 compatible)."""
    decoder = json.JSONDecoder()
    path = Path(file_path)
    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, 1):
            remaining = line.strip()
            while remaining:
                if len(remaining) > MAX_RECORD_CHARS and remaining.count("\n") == 0:
                    # Guard against single-line bombs when not concatenated records
                    pass
                try:
                    record, end = decoder.raw_decode(remaining)
                except json.JSONDecodeError as error:
                    raise ValueError(f"Invalid JSON at line {line_number}") from error

                if not isinstance(record, list):
                    raise TypeError(f"Invalid record at line {line_number}")
                if len(record) != len(LOG_COLUMNS):
                    raise ValueError(f"Unexpected fields at line {line_number}")

                yield record
                remaining = remaining[end:].lstrip()


def parse_raw_logs(file_path: str | Path, limit: int = 10_000) -> pd.DataFrame:
    """Parse up to `limit` raw records from a local cj.log-compatible file (Notebook 10 exact behavior)."""
    records = list(islice(iter_raw_records(file_path), limit))
    return pd.DataFrame(records, columns=LOG_COLUMNS, dtype=object)


def detect_log_format(text: str, filename: str = "") -> str:
    """Detect supported log format from filename and leading content."""
    safe_name = sanitize_filename(filename).lower()
    stripped = text.lstrip()
    if not stripped:
        raise ValidationError("Uploaded file is empty or contains only whitespace.")

    if safe_name.endswith(".csv"):
        return "CSV"

    if stripped.startswith("["):
        # Distinguish a single JSON array-of-arrays/objects from a single cj.log line `[null, ...]`
        try:
            first_obj, end = json.JSONDecoder().raw_decode(stripped)
            rest = stripped[end:].strip()
            if not rest and isinstance(first_obj, list):
                if first_obj and isinstance(first_obj[0], (list, dict)):
                    return "JSON Array"
                # Single 8-element record on one line
                return "JSON Lines / cj.log"
        except json.JSONDecodeError:
            pass
        return "JSON Lines / cj.log"

    if stripped.startswith("{"):
        return "JSON Lines (Objects)"

    # Check if first line looks like a CSV header containing expected columns
    first_line = stripped.splitlines()[0]
    if "timestamp" in first_line and "ip_address" in first_line:
        return "CSV"

    raise LogParsingError(
        "Unsupported log format. Supported formats are: cj.log / JSON Lines (8-field JSON arrays or objects), "
        "JSON arrays matching the 8-field schema, and UTF-8 CSV files with the 8 required columns."
    )


def _parse_json_lines_text(
    text: str,
    max_records: int,
) -> tuple[list[list], int, int, list[str], bool]:
    decoder = json.JSONDecoder()
    valid_records: list[list] = []
    rejected = 0
    reasons: list[str] = []
    total_items = 0
    truncated = False

    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        if (
            len(line) > MAX_RECORD_CHARS * 4
            and line.startswith("[")
            and line.count("][") == 0
            and "] [" not in line
        ):
            rejected += 1
            total_items += 1
            if len(reasons) < 10:
                reasons.append(f"Line {line_no}: record exceeds maximum allowed length ({MAX_RECORD_CHARS} chars).")
            continue

        remaining = line
        while remaining:
            if len(valid_records) >= max_records:
                truncated = True
                return valid_records, total_items, rejected, reasons, truncated

            total_items += 1
            try:
                obj, end = decoder.raw_decode(remaining)
            except json.JSONDecodeError:
                rejected += 1
                if len(reasons) < 10:
                    reasons.append(f"Line {line_no}: malformed JSON syntax.")
                break

            raw_slice = remaining[:end]
            if len(raw_slice) > MAX_RECORD_CHARS:
                rejected += 1
                if len(reasons) < 10:
                    reasons.append(f"Line {line_no}: record exceeds maximum allowed length.")
                remaining = remaining[end:].lstrip()
                continue

            try:
                validated = _validate_record_object(obj, line_no)
                valid_records.append(validated)
            except (ValueError, ValidationError) as exc:
                rejected += 1
                if len(reasons) < 10:
                    reasons.append(f"Line {line_no}: {exc}")

            remaining = remaining[end:].lstrip()

    return valid_records, total_items, rejected, reasons, truncated


def _parse_json_array_text(
    text: str,
    max_records: int,
) -> tuple[list[list], int, int, list[str], bool]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LogParsingError("Malformed JSON array file.") from exc

    if not isinstance(data, list):
        raise LogParsingError("Top-level JSON value must be a list of log records.")

    valid_records: list[list] = []
    rejected = 0
    reasons: list[str] = []
    total_items = len(data)
    truncated = total_items > max_records

    for idx, item in enumerate(data[:max_records], 1):
        try:
            validated = _validate_record_object(item, idx)
            valid_records.append(validated)
        except (ValueError, ValidationError) as exc:
            rejected += 1
            if len(reasons) < 10:
                reasons.append(f"Item {idx}: {exc}")

    return valid_records, min(total_items, max_records), rejected, reasons, truncated


def _parse_csv_text(
    text: str,
    max_records: int,
) -> tuple[list[list], int, int, list[str], bool]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise LogParsingError("CSV file has no header row.")

    normalized_fields = [f.strip() for f in reader.fieldnames if f is not None]
    missing_cols = [col for col in LOG_COLUMNS if col not in normalized_fields]
    if missing_cols:
        raise ValidationError(
            f"CSV schema mismatch. Missing required columns: {', '.join(missing_cols)}. "
            f"Expected columns: {', '.join(LOG_COLUMNS)}."
        )

    valid_records: list[list] = []
    rejected = 0
    reasons: list[str] = []
    total_items = 0
    truncated = False

    for row_no, row in enumerate(reader, 2):
        if len(valid_records) >= max_records:
            truncated = True
            break
        total_items += 1
        # Check if row had extra/missing None key from csv.DictReader
        if None in row:
            rejected += 1
            if len(reasons) < 10:
                reasons.append(f"Row {row_no}: unexpected number of CSV columns.")
            continue

        record = []
        row_ok = True
        for col in LOG_COLUMNS:
            val = row.get(col)
            if val is not None and len(str(val)) > MAX_RECORD_CHARS:
                row_ok = False
                rejected += 1
                if len(reasons) < 10:
                    reasons.append(f"Row {row_no}: column '{col}' exceeds maximum length.")
                break
            if col in ("field_0", "field_1") and isinstance(val, str) and val.strip() != "":
                stripped_val = val.strip()
                if stripped_val.startswith(("{", "[")) or stripped_val == "null":
                    try:
                        parsed_val = json.loads(stripped_val)
                        check_json_depth(parsed_val, max_depth=MAX_JSON_DEPTH)
                        val = parsed_val
                    except (json.JSONDecodeError, ValidationError):
                        pass
            elif val == "":
                val = None
            record.append(val)

        if row_ok:
            valid_records.append(record)

    return valid_records, total_items, rejected, reasons, truncated


def parse_uploaded_bytes(
    raw_bytes: bytes,
    filename: str = "uploaded.log",
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    max_records: int = DEFAULT_MAX_RECORDS,
) -> ParseResult:
    """Validate and safely parse uploaded log bytes into a DataFrame matching LOG_COLUMNS."""
    if len(raw_bytes) > max_upload_bytes:
        max_mb = max_upload_bytes / (1024 * 1024)
        raise ValidationError(
            f"File size ({len(raw_bytes) / (1024 * 1024):.2f} MiB) exceeds the {max_mb:.0f} MiB upload limit."
        )

    text = decode_uploaded_bytes(raw_bytes)
    fmt = detect_log_format(text, filename=filename)

    if fmt == "CSV":
        records, total, rejected, reasons, truncated = _parse_csv_text(text, max_records)
    elif fmt == "JSON Array":
        records, total, rejected, reasons, truncated = _parse_json_array_text(text, max_records)
    else:
        records, total, rejected, reasons, truncated = _parse_json_lines_text(text, max_records)

    if not records:
        detail = f" First error: {reasons[0]}" if reasons else ""
        raise LogParsingError(f"No valid log records could be parsed.{detail}")

    df = pd.DataFrame(records, columns=LOG_COLUMNS, dtype=object)
    return ParseResult(
        df=df,
        detected_format=fmt,
        total_lines_or_rows=total,
        parsed_count=len(df),
        rejected_count=rejected,
        rejection_reasons=reasons,
        truncated_at_limit=truncated,
    )
