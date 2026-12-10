"""Unified Event and Alert data models for SentinelLite SOC."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def parse_utc_timestamp(ts: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp string into a timezone-aware datetime."""
    normalized = ts.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_utc_timestamp(dt: datetime) -> str:
    """Format a datetime as canonical UTC ISO-8601 string with Z suffix."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(slots=True)
class Event:
    """Normalized Common Event Schema across Linux, Web, and Windows logs (FR-1)."""

    timestamp: str
    source_ip: str
    username: str | None
    event_type: str
    status: str
    resource: str
    raw_log: str
    log_source: str
    host: str = "unknown"
    user_agent: str = ""
    http_method: str = ""
    event_id: str = ""
    raw_resource: str = ""

    @property
    def parsed_timestamp(self) -> datetime:
        """Return the event timestamp as a UTC-aware datetime object."""
        return parse_utc_timestamp(self.timestamp)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the normalized event to a JSON-safe dictionary."""
        return asdict(self)


@dataclass(slots=True)
class Alert:
    """Structured security alert emitted by the correlation and detection engine."""

    alert_id: str
    rule_id: str
    rule_name: str
    severity: str
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str
    source_ip: str
    description: str
    first_seen: str
    last_seen: str
    event_count: int = 1
    affected_hosts: list[str] = field(default_factory=list)
    affected_users: list[str] = field(default_factory=list)
    log_sources: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    threat_intel: dict[str, Any] = field(default_factory=dict)
    recommended_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the alert to a dictionary."""
        return asdict(self)
