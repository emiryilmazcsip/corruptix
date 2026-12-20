"""Errors suitable for clear CLI diagnostics."""


class CorruptixError(Exception):
    """Base application error."""

    exit_code = 2


class ConfigurationError(CorruptixError):
    """An application setting is invalid."""


class ArtifactError(CorruptixError):
    """An input artifact cannot be safely read."""


class UnsupportedFormatError(CorruptixError):
    """The diagnostic format is not supported yet."""

    exit_code = 3


class MalformedDiagnosticError(CorruptixError):
    """A recognized diagnostic report is malformed."""

    exit_code = 4


class FuzzRunError(CorruptixError):
    """A user-selected local fuzz run could not start safely."""
