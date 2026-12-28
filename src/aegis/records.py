"""The record of what AEGIS did about an incident."""

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
)


class ActionRecord(BaseModel):
    """One block, pretend block or failed block."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_id: UUID = Field(default_factory=uuid4)
    agent_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    incident_id: UUID
    occurred_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    outcome: Literal["would_block", "blocked", "block_failed"]
    ip: IPvAnyAddress
    seconds: int = Field(ge=0, le=604_800)
    error: str | None = Field(default=None, max_length=500)

    @field_validator("occurred_at")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)
