"""Versioned deterministic diagnostic results."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from corruptix.models.artifact import Artifact
from corruptix.models.evidence import EvidenceItem

ErrorClass = Literal[
    "heap-use-after-free",
    "heap-buffer-overflow",
    "stack-buffer-overflow",
    "global-buffer-overflow",
    "stack-use-after-return",
    "stack-use-after-scope",
    "double-free",
    "alloc-dealloc-mismatch",
    "UNKNOWN",
]
FrameRole = Literal["access", "free", "allocation", "other"]


class StackFrame(BaseModel):
    """One parsed ASan frame with its source evidence ID."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.5"] = "0.5"
    index: int = Field(ge=0)
    role: FrameRole
    address: str | None = None
    function: str | None = None
    location: str | None = None
    line_number: int = Field(ge=1)
    evidence_id: UUID


class DiagnosticReport(BaseModel):
    """Structured observations parsed from one input artifact."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.5"] = "0.5"
    artifact_id: UUID
    raw_category: str
    access_kind: Literal["READ", "WRITE"] | None = None
    access_size: int | None = Field(default=None, ge=1)
    stack_frames: list[StackFrame] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)


class Finding(BaseModel):
    """Deterministic classification with supporting evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.2"] = "0.2"
    classification: ErrorClass
    evidence_ids: list[UUID] = Field(min_length=1)
    reason: str


class AnalysisResult(BaseModel):
    """Artifact, parsed report, and evidence-grounded finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.5"] = "0.5"
    artifact: Artifact
    report: DiagnosticReport
    finding: Finding
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def validate_provenance(self) -> "AnalysisResult":
        """Ensure every reference belongs to this artifact and report."""
        if self.report.artifact_id != self.artifact.id:
            raise ValueError("report artifact ID does not match")
        ids = {item.id for item in self.report.evidence}
        if any(item.artifact_id != self.artifact.id for item in self.report.evidence):
            raise ValueError("evidence artifact ID does not match")
        if not set(self.finding.evidence_ids) <= ids:
            raise ValueError("finding references missing evidence")
        if any(frame.evidence_id not in ids for frame in self.report.stack_frames):
            raise ValueError("frame references missing evidence")
        return self


class CrashCluster(BaseModel):
    """Repeated reports sharing a deterministic diagnostic fingerprint."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.2"] = "0.2"
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    classification: ErrorClass
    count: int = Field(ge=2)
