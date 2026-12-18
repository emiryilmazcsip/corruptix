"""Strict structured AI output and validation models."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from corruptix.models.diagnostic import ErrorClass

MissingKind = Literal[
    "allocation_site", "free_site", "access_site", "access_address", "reproducer"
]


class AIClaim(BaseModel):
    """A model claim linked to evidence or marked as a hypothesis."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    text: str = Field(min_length=1, max_length=500)
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=8)
    hypothesis: bool = False

    @model_validator(mode="after")
    def require_basis(self) -> "AIClaim":
        """Require evidence IDs unless explicitly hypothetical."""
        if not self.evidence_ids and not self.hypothesis:
            raise ValueError("claim needs evidence IDs or hypothesis=true")
        return self


class AIResponse(BaseModel):
    """Bounded Ollama JSON response; never a source of diagnostic facts."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    classification: ErrorClass
    summary: str = Field(min_length=1, max_length=1000)
    summary_hypothesis: Literal[True] = True
    claims: list[AIClaim] = Field(default_factory=list, max_length=8)
    missing_information: list[MissingKind] = Field(default_factory=list, max_length=8)


class ValidationResult(BaseModel):
    """Outcome of verifying one optional AI response."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.4"] = "0.4"
    status: Literal["accepted", "fallback"]
    model: str = Field(min_length=1, max_length=100)
    prompt_version: Literal["0.4.0"] = "0.4.0"
    response: AIResponse | None = None
    issues: list[str] = Field(default_factory=list)
