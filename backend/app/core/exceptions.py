class PhishTraceError(Exception):
    """Base exception for PhishTrace domain errors."""


class EmailValidationError(PhishTraceError):
    """Raised when an uploaded email file fails validation."""


class EmailParsingError(PhishTraceError):
    """Raised when an uploaded email file cannot be safely parsed."""
