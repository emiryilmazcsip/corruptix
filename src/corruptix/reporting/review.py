"""Compact, source-linked packets for local human review of AI output."""

from typing import Any

from corruptix.ai.models import ValidationResult
from corruptix.ai.redaction import redact
from corruptix.models.diagnostic import AnalysisResult


def build_review_packet(
    result: AnalysisResult, validation: ValidationResult
) -> dict[str, Any]:
    """Join accepted AI claims to cited source lines from the same analysis run."""
    evidence_by_id = {item.id: item for item in result.report.evidence}
    response = validation.response
    claims: list[dict[str, Any]] = []
    if response is not None:
        for claim in response.claims:
            cited = claim.evidence_ids[0]
            evidence = evidence_by_id.get(cited)
            claims.append(
                {
                    "kind": claim.kind,
                    "value": redact(claim.value)
                    if isinstance(claim.value, str)
                    else claim.value,
                    "role": claim.role,
                    "evidence_id": str(cited),
                    "source_line": evidence.start_line if evidence else None,
                    "observation": evidence.observation if evidence else None,
                    "excerpt": redact(evidence.excerpt[:160]) if evidence else None,
                }
            )
    return {
        "schema_version": "0.6",
        "artifact_sha256": result.artifact.sha256,
        "deterministic_classification": result.finding.classification,
        "ai_status": validation.status,
        "ai_issues": validation.issues,
        "model": validation.model,
        "prompt_version": validation.prompt_version,
        "ai_classification": response.classification if response else None,
        "summary": response.summary if response else None,
        "summary_hypothesis": response.summary_hypothesis if response else None,
        "missing_information": response.missing_information if response else [],
        "claims": claims,
    }
