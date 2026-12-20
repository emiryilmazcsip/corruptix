"""Best-effort redaction for diagnostic text sent to local inference."""

import re

SENSITIVE = [
    (
        re.compile(r"(?i)\b(api[_-]?key|token|password|secret)\s*[:=]\s*\S+"),
        "[CREDENTIAL]",
    ),
    (re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}"), "[EMAIL]"),
    (re.compile(r"[A-Za-z]:\\[^\r\n]+"), "[PATH]"),
    (re.compile(r"/(?:home|Users)/[^\r\n]+"), "[PATH]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[IP]"),
    (re.compile(r"\b0x[0-9a-fA-F]{6,}\b"), "[ADDRESS]"),
]


def redact(value: str) -> str:
    """Remove common private identifiers before local inference."""
    for pattern, replacement in SENSITIVE:
        value = pattern.sub(replacement, value)
    return value
