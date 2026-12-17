"""Model validation tests."""

from uuid import uuid4

import pytest
from pydantic import ValidationError

from corruptix.models.artifact import Artifact
from corruptix.models.evidence import EvidenceItem


def test_artifact_identity_and_sha_validation() -> None:
    values = dict(
        source_path="/example.log",
        filename="example.log",
        sha256="a" * 64,
        size_bytes=10,
        format="addresssanitizer",
    )
    first = Artifact(**values)
    second = Artifact(**values)
    assert first.id != second.id
    assert first.schema_version == "0.1"
    with pytest.raises(ValidationError):
        Artifact(**{**values, "sha256": "wrong"})


def test_evidence_requires_provenance() -> None:
    artifact_id = uuid4()
    evidence = EvidenceItem(
        artifact_id=artifact_id,
        start_line=2,
        end_line=3,
        observation="read reported",
        excerpt="READ of size 4",
    )
    assert evidence.artifact_id == artifact_id
    with pytest.raises(ValidationError):
        EvidenceItem(
            artifact_id=artifact_id,
            start_line=3,
            end_line=2,
            observation="read reported",
            excerpt="READ of size 4",
        )
