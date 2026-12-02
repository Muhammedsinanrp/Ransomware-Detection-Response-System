"""Validated forensic evidence collection metadata."""

from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)


class EvidenceMetadata(BaseModel):
    """One record per evidence collection event."""

    model_config = ConfigDict(
        strict=True,
        extra="forbid",
        frozen=True,
    )

    schema_version: Literal[1] = 1
    evidence_id: UUID
    incident_id: int | None = Field(default=None, gt=0)
    source_relative_path: str = Field(
        min_length=1,
        max_length=4096,
    )
    evidence_name: str = Field(
        pattern=r"^(?:[0-9a-f]{32}|[0-9a-f]{64})[.]bin$"
    )
    sha256: str = Field(
        pattern=r"^[0-9a-f]{64}$"
    )
    size_bytes: int = Field(
        ge=0,
        le=25 * 1024**2,
    )
    collected_at: datetime
    action: Literal[
        "evidence_preserved",
        "evidence_reused",
    ]
    simulation_mode: Literal[True] = True

    @field_validator("schema_version", mode="before")
    @classmethod
    def validate_schema_version(cls, value):
        if type(value) is not int or value != 1:
            raise ValueError("Integer schema version 1 required")
        return value

    @field_validator("evidence_id")
    @classmethod
    def validate_evidence_id(cls, value):
        if value.version != 4:
            raise ValueError("UUID v4 required")
        return value

    @field_validator("source_relative_path")
    @classmethod
    def validate_source_path(cls, value):
        path = PurePosixPath(value)

        if (
            not value.strip()
            or any(ord(char) < 32 for char in value)
            or chr(127) in value
            or path.is_absolute()
            or ".." in path.parts
            or len(path.parts) < 3
            or path.parts[:2] != ("data", "sandbox")
            or path.as_posix() != value
        ):
            raise ValueError("Invalid sandbox source path")

        return value

    @field_validator("collected_at")
    @classmethod
    def validate_timestamp(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timezone-aware timestamp required")

        return value.astimezone(timezone.utc)

    @field_validator("simulation_mode", mode="before")
    @classmethod
    def validate_simulation_mode(cls, value):
        if value is not True:
            raise ValueError("Simulation mode required")
        return value

    @model_validator(mode="after")
    def validate_content_identity(self):
        stem = self.evidence_name[:-4]

        if len(stem) == 64 and stem != self.sha256:
            raise ValueError("Evidence digest mismatch")

        if (
            self.action == "evidence_reused"
            and stem != self.sha256
        ):
            raise ValueError("Invalid reused evidence identity")

        return self
