"""Source-linked diagnostic observations."""

from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator


class EvidenceItem(BaseModel):
    """An observation with a traceable location in an artifact."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["0.1"] = "0.1"
    id: UUID = Field(default_factory=uuid4)
    artifact_id: UUID
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    observation: str = Field(min_length=1)
    excerpt: str = Field(min_length=1)

    @model_validator(mode="after")
    def validate_line_range(self) -> "EvidenceItem":
        """Require a forward source range."""
        if self.end_line < self.start_line:
            raise ValueError("end_line must be at least start_line")
        return self
