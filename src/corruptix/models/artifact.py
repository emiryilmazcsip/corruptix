"""Artifact identity and source metadata."""

from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class Artifact(BaseModel):
    """Metadata for one safely ingested diagnostic text file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["0.1"] = "0.1"
    id: UUID = Field(default_factory=uuid4)
    source_path: str = Field(min_length=1)
    filename: str = Field(min_length=1)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=1)
    format: Literal["addresssanitizer"]
