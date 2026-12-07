"""Security utilities for untrusted log input, filename sanitization, and safe exports."""

from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Any

import pandas as pd

from src.config import MAX_JSON_DEPTH
from src.exceptions import ValidationError

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(filename: str | None) -> str:
    """Return a safe basename stripped of path traversal and special characters."""
    if not filename:
        return "uploaded_logs.log"
    base = Path(str(filename).replace("\\", "/")).name
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not cleaned:
        return "uploaded_logs.log"
    return cleaned[:120]


def check_json_depth(obj: Any, max_depth: int = MAX_JSON_DEPTH, _depth: int = 0) -> None:
    """Reject excessively nested JSON structures to prevent stack/memory abuse."""
    if _depth > max_depth:
        raise ValidationError(
            f"JSON nesting depth exceeds the maximum allowed limit ({max_depth})."
        )
    if isinstance(obj, dict):
        for v in obj.values():
            check_json_depth(v, max_depth=max_depth, _depth=_depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            check_json_depth(item, max_depth=max_depth, _depth=_depth + 1)


def escape_html(value: Any) -> str:
    """Escape untrusted text for safe HTML rendering."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return ""
    return html.escape(str(value), quote=True)


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection (CWE-1236) in CSV cells."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return ""
    if isinstance(value, (int, float, bool)):
        return value
    text = str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def sanitize_dataframe_for_csv(df: pd.DataFrame) -> pd.DataFrame:
    """Return a copy of df with all string/object columns neutralized against CSV formula injection."""
    safe_df = df.copy()
    for col in safe_df.columns:
        if pd.api.types.is_object_dtype(safe_df[col]) or pd.api.types.is_string_dtype(safe_df[col]):
            safe_df[col] = safe_df[col].map(sanitize_csv_cell)
    return safe_df


def decode_uploaded_bytes(raw_bytes: bytes) -> str:
    """Decode uploaded bytes safely as UTF-8 (with BOM support) or raise ValidationError."""
    if not raw_bytes:
        raise ValidationError("Uploaded file is empty.")
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError(
            "File encoding is not valid UTF-8. Please upload a UTF-8 encoded log or CSV file."
        ) from exc
