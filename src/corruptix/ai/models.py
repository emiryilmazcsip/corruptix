"""Strict structured AI output and validation models."""

from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator

from corruptix.models.diagnostic import ErrorClass

MissingKind = Literal[
    "allocation_site", "free_site", "access_site", "access_address", "reproducer"
]
ClaimKind = Literal[
    "diagnostic_category",
    "access_kind",
    "access_size",
    "frame_function",
    "frame_location",
]
ClaimRole = Literal["access", "free", "allocation"]


class AIClaim(BaseModel):
    """A typed diagnostic fact cited to exactly one source observation."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.5"] = "0.5"
    kind: ClaimKind
    value: StrictStr | StrictInt
    role: ClaimRole | None = None
    evidence_ids: list[UUID] = Field(min_length=1, max_length=1)

    @model_validator(mode="after")
    def require_role_for_frame(self) -> "AIClaim":
        """Use stack roles only for claims about a stack frame."""
        is_frame = self.kind in {"frame_function", "frame_location"}
        if is_frame != (self.role is not None):
            raise ValueError("frame claims require a role; other claims forbid it")
        if self.kind == "access_size" and not isinstance(self.value, int):
            raise ValueError("access_size requires an integer value")
        if self.kind != "access_size" and not isinstance(self.value, str):
            raise ValueError("this claim requires a string value")
        if len(str(self.value)) > 500:
            raise ValueError("claim value is too long")
        return self


class AIResponse(BaseModel):
    """Bounded Ollama JSON response; never a source of diagnostic facts."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.5.1"] = "0.5.1"
    classification: ErrorClass
    summary: str = Field(min_length=1, max_length=1000)
    summary_hypothesis: Literal[True] = True
    claims: list[AIClaim] = Field(min_length=1, max_length=3)
    missing_information: list[MissingKind] = Field(default_factory=list, max_length=8)

    @model_validator(mode="before")
    @classmethod
    def label_summary_as_hypothesis(cls, data: Any) -> Any:
        """Own the summary label even if a model outputs a different value."""
        if isinstance(data, dict):
            return {**data, "summary_hypothesis": True}
        return data


class ValidationResult(BaseModel):
    """Outcome of verifying one optional AI response."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.5"] = "0.5"
    status: Literal["accepted", "fallback"]
    model: str = Field(min_length=1, max_length=100)
    prompt_version: Literal["0.5.3"] = "0.5.3"
    response: AIResponse | None = None
    issues: list[str] = Field(default_factory=list)
