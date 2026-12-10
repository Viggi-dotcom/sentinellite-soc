"""Parser for Windows Security Event Logs (CSV and JSON exports)."""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.models import Event, format_utc_timestamp

_SUPPORTED_EVENT_IDS = {
    "4625": ("auth_failure", "failure"),
    "4624": ("auth_success", "success"),
}

_TIMESTAMP_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%d/%m/%Y %H:%M:%S",
    "%d-%m-%Y %H:%M:%S",
)

_MSG_IP_RE = re.compile(
    r"(?:Source Network Address|Client Address)\s*:\s*([^\s,;]+)",
    re.IGNORECASE,
)
_MSG_USER_RE = re.compile(
    r"(?:Account Name|TargetUserName)\s*:\s*([^\s,;]+)",
    re.IGNORECASE,
)


def _first_present(row: dict[str, Any], candidates: tuple[str, ...]) -> str:
    """Return the first non-empty field value matching any candidate key (case-insensitive)."""
    lowered = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    for key in candidates:
        val = lowered.get(key.lower())
        if val is not None and str(val).strip() not in ("", "-", "N/A", "null"):
            return str(val).strip()
    return ""


def _parse_win_timestamp(raw_ts: str) -> datetime | None:
    """Parse common Windows Event Log timestamp formats into UTC-aware datetime."""
    ts = raw_ts.strip()
    if not ts:
        return None

    iso_candidate = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    for fmt in _TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(ts, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _valid_ip(candidate: str) -> str | None:
    """Validate and normalize IPv4/IPv6 string."""
    cleaned = candidate.strip()
    if not cleaned or cleaned in ("-", "::", "0.0.0.0"):
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def parse_windows_event_record(record: dict[str, Any]) -> Event | None:
    """Normalize a single Windows Security Event dictionary (from CSV or JSON)."""
    if not isinstance(record, dict):
        return None

    event_id_raw = _first_present(record, ("EventID", "Event ID", "Id", "event_id", "EventCode"))
    # Handle values like "4625" or "4625.0"
    event_id = event_id_raw.split(".")[0].strip()
    if event_id not in _SUPPORTED_EVENT_IDS:
        return None

    ts_raw = _first_present(
        record,
        ("TimeCreated", "Date and Time", "Timestamp", "TimeGenerated", "@timestamp", "timestamp"),
    )
    dt = _parse_win_timestamp(ts_raw)
    if dt is None:
        return None

    message = _first_present(record, ("Message", "Description", "raw_log"))
    ip_raw = _first_present(
        record,
        (
            "IpAddress",
            "Source Network Address",
            "SourceIP",
            "source_ip",
            "ClientAddress",
            "SourceAddress",
        ),
    )
    if not ip_raw and message:
        if m := _MSG_IP_RE.search(message):
            ip_raw = m.group(1)

    source_ip = _valid_ip(ip_raw)
    if not source_ip:
        return None

    username = _first_present(
        record,
        ("TargetUserName", "Account Name", "Username", "username", "SubjectUserName", "User"),
    )
    if not username and message:
        matches = _MSG_USER_RE.findall(message)
        for candidate in matches:
            if candidate not in ("-", "SYSTEM") and not candidate.endswith("$"):
                username = candidate
                break

    host = _first_present(
        record,
        ("Computer", "MachineName", "Host", "host", "WorkstationName", "Source"),
    ) or "windows-host"

    event_type, status = _SUPPORTED_EVENT_IDS[event_id]
    raw_repr = json.dumps(record, ensure_ascii=False, sort_keys=True)

    return Event(
        timestamp=format_utc_timestamp(dt),
        source_ip=source_ip,
        username=username or "unknown",
        event_type=event_type,
        status=status,
        resource=f"Security/EventID-{event_id}",
        raw_log=raw_repr,
        log_source="windows_events",
        host=host,
        event_id=event_id,
    )


def parse_windows_events_file(path: str | Path) -> list[Event]:
    """Read and parse a Windows Security Event CSV or JSON export file."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8", errors="replace").strip()
    if not content:
        return []

    events: list[Event] = []
    if file_path.suffix.lower() == ".json" or content.startswith(("[", "{")):
        try:
            payload = json.loads(content)
        except json.JSONDecodeError:
            # Also try NDJSON (one JSON object per line)
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if ev := parse_windows_event_record(item):
                    events.append(ev)
            return events

        records = payload if isinstance(payload, list) else payload.get("events", [payload])
        for item in records:
            if ev := parse_windows_event_record(item):
                events.append(ev)
        return events

    # Default: CSV export
    reader = csv.DictReader(content.splitlines())
    for row in reader:
        if ev := parse_windows_event_record(row):
            events.append(ev)
    return events
