"""The standard shape of every AEGIS security event."""

from datetime import UTC, datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from uuid import UUID, uuid4

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
)


class EventType(StrEnum):
    """What happened."""

    SSH_AUTH_FAILURE = "ssh_auth_failure"
    SSH_AUTH_SUCCESS = "ssh_auth_success"


class Severity(StrEnum):
    """How serious it is."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityEvent(BaseModel):
    """One observation reported by an agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID = Field(default_factory=uuid4)
    event_type: EventType
    occurred_at: AwareDatetime
    agent_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    source_ip: IPvAnyAddress | None = None
    username: str | None = Field(default=None, max_length=256)
    severity: Severity = Severity.INFO

    @field_validator("source_ip", mode="before")
    @classmethod
    def _require_plain_text(cls, value: object) -> object:
        if value is None or isinstance(value, (IPv4Address, IPv6Address)):
            return value
        if not isinstance(value, str) or "%" in value:
            raise ValueError("source_ip must be a plain IP address")
        return value

    @field_validator("source_ip")
    @classmethod
    def _unwrap_ipv4(
        cls, value: IPv4Address | IPv6Address | None
    ) -> IPv4Address | IPv6Address | None:
        # "::ffff:192.0.2.1" is the IPv4 address 192.0.2.1 in disguise.
        if isinstance(value, IPv6Address) and value.ipv4_mapped:
            return value.ipv4_mapped
        return value

    @field_validator("occurred_at")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)
