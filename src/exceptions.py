"""Custom exceptions for Sentinel AI log processing and classification."""


class SentinelError(Exception):
    """Base exception for application-level errors."""


class ValidationError(SentinelError):
    """Raised when uploaded file, schema, or feature validation fails."""


class LogParsingError(SentinelError):
    """Raised when a log file cannot be parsed safely."""


class ModelLoadError(SentinelError):
    """Raised when a trusted model or configuration artifact fails to load or verify."""


class InferenceError(SentinelError):
    """Raised when model inference fails validation or execution."""
