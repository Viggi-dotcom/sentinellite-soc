"""Parser for Apache and Nginx Combined/Common Access Logs."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import unquote

from src.models import Event, format_utc_timestamp

# Combined Log Format:
# 192.168.56.101 - - [10/Dec/2026:14:30:05 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"
# Also handles Common Log Format (no referer or user-agent).
_ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

_TIMESTAMP_FORMATS = (
    "%d/%b/%Y:%H:%M:%S %z",
    "%d/%b/%Y:%H:%M:%S",
)


def _decode_url_payload(value: str, passes: int = 2) -> str:
    """Safely URL-decode payloads (handles single and double URL encoding)."""
    decoded = value
    for _ in range(passes):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    return decoded


def _parse_web_timestamp(ts_raw: str) -> datetime | None:
    """Parse Apache/Nginx timestamp into a UTC-aware datetime."""
    ts_clean = ts_raw.strip()
    for fmt in _TIMESTAMP_FORMATS:
        try:
            dt = datetime.strptime(ts_clean, fmt)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def _valid_ip(candidate: str) -> str | None:
    """Validate and normalize IPv4/IPv6 strings."""
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def parse_web_access_line(line: str, *, host: str = "web-server") -> Event | None:
    """Parse a single Apache/Nginx access.log line into a normalized Event."""
    raw = line.rstrip("\r\n")
    if not raw.strip():
        return None

    match = _ACCESS_LOG_RE.match(raw)
    if not match:
        return None

    ip_str = _valid_ip(match.group("ip"))
    if not ip_str:
        return None

    dt = _parse_web_timestamp(match.group("timestamp"))
    if dt is None:
        return None

    raw_user = match.group("user")
    username = None if raw_user in ("-", "") else raw_user

    request_str = match.group("request").strip()
    parts = request_str.split()
    method = parts[0] if len(parts) >= 1 else ""
    raw_target = parts[1] if len(parts) >= 2 else request_str
    decoded_target = _decode_url_payload(raw_target)

    status_code = match.group("status")
    user_agent = _decode_url_payload(match.group("user_agent") or "", passes=1)

    return Event(
        timestamp=format_utc_timestamp(dt),
        source_ip=ip_str,
        username=username,
        event_type="http_request",
        status=status_code,
        resource=decoded_target,
        raw_log=raw,
        log_source="web_access",
        host=host,
        user_agent=user_agent,
        http_method=method,
        raw_resource=raw_target,
    )


def parse_web_access_lines(lines: Iterable[str], *, host: str = "web-server") -> list[Event]:
    """Parse an iterable of access.log lines, skipping malformed entries."""
    events: list[Event] = []
    for line in lines:
        event = parse_web_access_line(line, host=host)
        if event is not None:
            events.append(event)
    return events


def parse_web_access_file(path: str | Path, *, host: str = "web-server") -> list[Event]:
    """Read and parse an Apache/Nginx access log file into normalized Events."""
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        return parse_web_access_lines(handle, host=host)
