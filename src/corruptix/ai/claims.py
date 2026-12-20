"""Candidate diagnostic facts and exact claim-to-evidence checks."""

from typing import cast
from uuid import UUID

from corruptix.ai.models import AIClaim, ClaimKind
from corruptix.ai.redaction import redact
from corruptix.models.diagnostic import AnalysisResult, FrameRole


def candidate_claims(
    result: AnalysisResult, included_ids: set[UUID]
) -> list[dict[str, object]]:
    """Offer a bounded set of extracted facts for hybrid explanation."""
    candidates: list[AIClaim] = []
    evidence = result.report.evidence
    header = next(
        (item for item in evidence if item.observation == "ASan error category"), None
    )
    access = next(
        (item for item in evidence if item.observation == "Memory access"), None
    )
    if header and header.id in included_ids:
        candidates.append(
            AIClaim(
                kind="diagnostic_category",
                value=result.report.raw_category,
                evidence_ids=[header.id],
            )
        )
    if access and access.id in included_ids:
        if result.report.access_kind:
            candidates.append(
                AIClaim(
                    kind="access_kind",
                    value=result.report.access_kind,
                    evidence_ids=[access.id],
                )
            )
        if result.report.access_size is not None:
            candidates.append(
                AIClaim(
                    kind="access_size",
                    value=result.report.access_size,
                    evidence_ids=[access.id],
                )
            )
    counts: dict[FrameRole, int] = {
        "access": 0,
        "free": 0,
        "allocation": 0,
        "other": 0,
    }
    for frame in result.report.stack_frames:
        if frame.role == "other" or frame.evidence_id not in included_ids:
            continue
        if counts[frame.role] >= 2:
            continue
        counts[frame.role] += 1
        for kind, value in (
            ("frame_function", frame.function),
            ("frame_location", frame.location),
        ):
            if value is None:
                continue
            visible = redact(value)
            if len(visible) > 160 or "[PATH]" in visible:
                continue
            candidates.append(
                AIClaim(
                    kind=cast(ClaimKind, kind),
                    value=visible,
                    role=frame.role,
                    evidence_ids=[frame.evidence_id],
                )
            )
    return [candidate.model_dump(mode="json") for candidate in candidates[:16]]


def claim_issue(result: AnalysisResult, claim: AIClaim) -> str | None:
    """Check a claim's value, role, and citation against one parsed observation."""
    cited = claim.evidence_ids[0]
    evidence = next((item for item in result.report.evidence if item.id == cited), None)
    if evidence is None:
        return "AI claim references unknown evidence"
    kind: ClaimKind = claim.kind
    expected: str | int | None
    if kind == "diagnostic_category":
        expected = result.report.raw_category
        observation = "ASan error category"
    elif kind == "access_kind":
        expected = result.report.access_kind
        observation = "Memory access"
    elif kind == "access_size":
        expected = result.report.access_size
        observation = "Memory access"
    else:
        frame = next(
            (item for item in result.report.stack_frames if item.evidence_id == cited),
            None,
        )
        if frame is None or frame.role != claim.role:
            return f"AI {kind} claim cites a frame with the wrong role or evidence"
        frame_value = frame.function if kind == "frame_function" else frame.location
        expected = redact(frame_value) if frame_value is not None else None
        observation = "Stack frame"
    if evidence.observation != observation:
        return f"AI {kind} claim cites the wrong evidence type"
    if expected is None or claim.value != expected:
        return f"AI {kind} claim contradicts extracted evidence"
    return None
