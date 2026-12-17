"""Recognize the initial supported diagnostic format."""

import re
from typing import Literal

from corruptix.core.exceptions import MalformedDiagnosticError, UnsupportedFormatError

ASAN_HEADER = re.compile(
    r"^==\d+==ERROR: AddressSanitizer: [A-Za-z][A-Za-z0-9_-]*\b",
    re.MULTILINE,
)


def detect_format(text: str) -> Literal["addresssanitizer"]:
    """Identify a basic AddressSanitizer report or raise a useful error."""
    if ASAN_HEADER.search(text):
        return "addresssanitizer"
    if "AddressSanitizer" in text:
        raise MalformedDiagnosticError(
            "AddressSanitizer report has no valid ERROR header"
        )
    raise UnsupportedFormatError("Unsupported diagnostic format")
