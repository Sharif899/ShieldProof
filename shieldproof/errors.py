"""Typed errors raised by ShieldProof.

Every public entry point fails with one of these types so callers can
distinguish bad input from a refused operation without string matching.
"""


class ShieldProofError(Exception):
    """Base class for every error ShieldProof raises on purpose."""


class InputTooLargeError(ShieldProofError):
    """Raised when an input exceeds a documented safety cap."""

    def __init__(self, label: str, size: int, cap: int) -> None:
        self.label = label
        self.size = size
        self.cap = cap
        super().__init__(
            f"{label} is {size} units which exceeds the cap of {cap} units"
        )


class ParseError(ShieldProofError):
    """Raised when a log or manifest cannot be parsed safely."""

    def __init__(self, message: str, line_number: int | None = None) -> None:
        self.line_number = line_number
        if line_number is not None:
            message = f"line {line_number}: {message}"
        super().__init__(message)


class ValidationError(ShieldProofError):
    """Raised when a value is well formed but not acceptable."""


class IntegrityError(ShieldProofError):
    """Raised when evidence fails a hash chain or audit chain check."""


class ConfigurationError(ShieldProofError):
    """Raised when rule configuration is inconsistent or unsafe."""
