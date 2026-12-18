"""Shared deterministic diagnostic analysis workflow."""

import hashlib
import json
from pathlib import Path
from typing import cast

from corruptix.core.config import AppConfig
from corruptix.ingestion.text import read_diagnostic_text
from corruptix.models.artifact import Artifact
from corruptix.models.diagnostic import AnalysisResult, ErrorClass, Finding
from corruptix.parsers.asan import parse_asan
from corruptix.parsers.detect import detect_format

KNOWN: set[str] = {
    "heap-use-after-free",
    "heap-buffer-overflow",
    "stack-buffer-overflow",
    "global-buffer-overflow",
    "stack-use-after-return",
    "stack-use-after-scope",
    "double-free",
    "alloc-dealloc-mismatch",
}


def _ingest(path: Path, config: AppConfig) -> tuple[Artifact, str]:
    raw, text = read_diagnostic_text(path, max_bytes=config.max_artifact_bytes)
    detected = detect_format(text)
    artifact = Artifact(
        source_path=str(path.absolute()),
        filename=path.name,
        sha256=hashlib.sha256(raw).hexdigest(),
        size_bytes=len(raw),
        format=detected,
    )
    return artifact, text


def analyze_artifact(path: Path, config: AppConfig) -> Artifact:
    """Ingest an existing report and return its verified metadata."""
    return _ingest(path, config)[0]


def analyze_report(path: Path, config: AppConfig) -> AnalysisResult:
    """Parse and classify an ASan report from verified local text."""
    artifact, text = _ingest(path, config)
    report = parse_asan(text, artifact.id)
    header = report.evidence[0]
    if report.raw_category in KNOWN and report.stack_frames:
        classification = cast(ErrorClass, report.raw_category)
        reason = "Recognized ASan category with a stack frame"
    else:
        classification = "UNKNOWN"
        reason = "Unrecognized category or insufficient stack evidence"
    finding = Finding(
        classification=classification,
        evidence_ids=[header.id, report.stack_frames[0].evidence_id]
        if report.stack_frames and classification != "UNKNOWN"
        else [header.id],
        reason=reason,
    )
    if report.stack_frames:
        basis = [classification, report.raw_category]
        for frame in report.stack_frames[:3]:
            location = (frame.location or "").replace("\\", "/").rsplit("/", 1)[-1]
            basis.extend([frame.function or "", location])
    else:
        basis = [classification, report.raw_category, artifact.sha256]
    fingerprint = hashlib.sha256(
        json.dumps(basis, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return AnalysisResult(
        artifact=artifact, report=report, finding=finding, fingerprint=fingerprint
    )
