"""Shared application workflow for initial artifact analysis."""

import hashlib
from pathlib import Path

from corruptix.core.config import AppConfig
from corruptix.ingestion.text import read_diagnostic_text
from corruptix.models.artifact import Artifact
from corruptix.parsers.detect import detect_format


def analyze_artifact(path: Path, config: AppConfig) -> Artifact:
    """Ingest an existing report and return its verified metadata."""
    raw, text = read_diagnostic_text(path, max_bytes=config.max_artifact_bytes)
    detected = detect_format(text)
    return Artifact(
        source_path=str(path.absolute()),
        filename=path.name,
        sha256=hashlib.sha256(raw).hexdigest(),
        size_bytes=len(raw),
        format=detected,
    )
