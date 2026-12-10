"""Parser for Linux /var/log/auth.log SSH authentication events."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from src.models import Event, format_utc_timestamp

_MONTH_MAP = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# Syslog header: "Dec 10 14:22:01 hostname sshd[1234]: <message>"
# Also supports ISO timestamps if rsyslog uses high-precision timestamps.
_SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\[:\s]+)(?:\[\d+\])?:\s+"
    r"(?P<message>.+)$"
)

_ISO_SYSLOG_RE = re.compile(
    r"^(?P<iso_ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\[:\s]+)(?:\[\d+\])?:\s+"
    r"(?P<message>.+)$"
)

_FAILED_PASSWORD_RE = re.compile(
    r"Failed (?:password|none) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+)(?: port \d+)?"
)

_INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port \d+)?"
)

_AUTH_FAIL_PAM_RE = re.compile(
    r"authentication failure;.*?\brhost=(?P<ip>\S+)(?:.*?\buser=(?P<user>\S+))?"
)

_ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) "
    r"from (?P<ip>\S+)(?: port \d+)?"
)


def _valid_ip(candidate: str) -> str | None:
    """Validate and normalize an IPv4/IPv6 string."""
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def _resolve_syslog_timestamp(
    month_str: str,
    day_str: str,
    time_str: str,
    year: int,
) -> datetime | None:
    """Build a UTC datetime from syslog month/day/time and explicit year."""
    month = _MONTH_MAP.get(month_str)
    if month is None:
        return None
    try:
        hour, minute, second = (int(part) for part in time_str.split(":"))
        return datetime(year, month, int(day_str), hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_linux_auth_line(
    line: str,
    *,
    year: int | None = None,
    previous_month: int | None = None,
    reference_date: datetime | None = None,
) -> tuple[Event | None, int, int | None]:
    """Parse a single auth.log line into a normalized Event.

    Returns ``(event_or_none, resolved_year, resolved_month)`` so sequential
    line callers can preserve year-rollover state across Dec -> Jan boundaries.
    """
    raw = line.rstrip("\r\n")
    ref_dt = reference_date or datetime.now(timezone.utc)
    current_year = year if year is not None else ref_dt.year

    if not raw.strip():
        return None, current_year, previous_month

    dt: datetime | None = None
    host = "unknown"
    process = ""
    message = ""
    current_month = previous_month

    iso_match = _ISO_SYSLOG_RE.match(raw)
    if iso_match:
        ts_str = iso_match.group("iso_ts")
        if ts_str.endswith("Z"):
            ts_str = ts_str[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(ts_str)
            dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
            current_year = dt.year
            current_month = dt.month
        except ValueError:
            return None, current_year, previous_month
        host = iso_match.group("host")
        process = iso_match.group("process")
        message = iso_match.group("message")
    else:
        match = _SYSLOG_RE.match(raw)
        if not match:
            return None, current_year, previous_month

        month_num = _MONTH_MAP.get(match.group("month"))
        if month_num is None:
            return None, current_year, previous_month

        # Handle Dec -> Jan rollover in a continuous log stream.
        if previous_month is not None and previous_month == 12 and month_num == 1:
            current_year += 1
        elif previous_month is None and year is None:
            # If the log starts in late year (e.g. Dec) while reference_date is early Jan,
            # shift back by 1 year so historical logs aren't placed in the future.
            if month_num > ref_dt.month and (month_num - ref_dt.month) >= 6:
                current_year -= 1

        dt = _resolve_syslog_timestamp(
            match.group("month"),
            match.group("day"),
            match.group("time"),
            current_year,
        )
        if dt is None:
            return None, current_year, previous_month

        current_month = month_num
        host = match.group("host")
        process = match.group("process")
        message = match.group("message")

    if "sshd" not in process.lower() and "pam" not in message.lower():
        return None, current_year, current_month

    event_type = ""
    status = ""
    username: str | None = None
    ip_str: str | None = None

    if m := _FAILED_PASSWORD_RE.search(message):
        event_type = "auth_failure"
        status = "failure"
        username = m.group("user")
        ip_str = _valid_ip(m.group("ip"))
    elif m := _ACCEPTED_RE.search(message):
        event_type = "auth_success"
        status = "success"
        username = m.group("user")
        ip_str = _valid_ip(m.group("ip"))
    elif m := _INVALID_USER_RE.search(message):
        event_type = "auth_failure"
        status = "failure"
        username = m.group("user")
        ip_str = _valid_ip(m.group("ip"))
    elif m := _AUTH_FAIL_PAM_RE.search(message):
        event_type = "auth_failure"
        status = "failure"
        username = m.group("user") or "unknown"
        ip_str = _valid_ip(m.group("ip"))
    else:
        return None, current_year, current_month

    if not ip_str:
        return None, current_year, current_month

    event = Event(
        timestamp=format_utc_timestamp(dt),
        source_ip=ip_str,
        username=username,
        event_type=event_type,
        status=status,
        resource=process or "sshd",
        raw_log=raw,
        log_source="linux_auth",
        host=host,
    )
    return event, current_year, current_month


def parse_linux_auth_lines(
    lines: Iterable[str],
    *,
    reference_year: int | None = None,
    reference_date: datetime | None = None,
) -> list[Event]:
    """Parse an iterable of auth.log lines while maintaining year-rollover state."""
    events: list[Event] = []
    current_year = reference_year
    prev_month: int | None = None

    for line in lines:
        event, resolved_year, resolved_month = parse_linux_auth_line(
            line,
            year=current_year,
            previous_month=prev_month,
            reference_date=reference_date,
        )
        current_year = resolved_year
        prev_month = resolved_month
        if event is not None:
            events.append(event)

    return events


def parse_linux_auth_file(
    path: str | Path,
    *,
    reference_year: int | None = None,
    reference_date: datetime | None = None,
) -> list[Event]:
    """Read and parse a Linux auth.log file into normalized Events."""
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        return parse_linux_auth_lines(
            handle,
            reference_year=reference_year,
            reference_date=reference_date,
        )
