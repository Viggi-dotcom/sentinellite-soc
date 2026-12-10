"""Threat intelligence IP enrichment using AbuseIPDB with 24h local JSON cache & mock mode."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv

from src.models import Alert, format_utc_timestamp, parse_utc_timestamp

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_TTL_HOURS = 24


def is_public_ip(ip_str: str) -> bool:
    """Return True if the IP is globally routable (not RFC1918, loopback, link-local, etc.)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _deterministic_mock_intel(ip_str: str, *, source: str) -> dict[str, Any]:
    """Generate deterministic mock threat intelligence for offline/lab testing."""
    digest = hashlib.sha256(ip_str.encode("utf-8")).hexdigest()
    score = 65 + (int(digest[:2], 16) % 35)  # 65..99 for simulated attacker IPs
    reports = 12 + (int(digest[2:4], 16) % 180)
    countries = ["NL", "DE", "RU", "US", "SG", "RO"]
    isps = [
        "DigitalOcean, LLC",
        "Hetzner Online GmbH",
        "OVH SAS",
        "Lab Attack Network",
        "Choopa, LLC",
    ]
    return {
        "ip": ip_str,
        "is_public": is_public_ip(ip_str),
        "abuse_confidence_score": score,
        "total_reports": reports,
        "country_code": countries[int(digest[4:6], 16) % len(countries)] if is_public_ip(ip_str) else "LAB",
        "isp": isps[int(digest[6:8], 16) % len(isps)] if is_public_ip(ip_str) else "Simulated RFC1918 Lab Subnet",
        "usage_type": "Data Center/Web Hosting/Transit" if is_public_ip(ip_str) else "Private Lab Network",
        "is_tor": False,
        "source": source,
        "cache_hit": False,
    }


class ThreatIntelEnricher:
    """Enriches alert source IPs via AbuseIPDB API with 24h caching and offline mock support."""

    def __init__(
        self,
        *,
        cache_path: str | Path = "cache/intel_cache.json",
        offline: bool = False,
        enrich_private_mock: bool = False,
        cache_ttl_hours: int = CACHE_TTL_HOURS,
        timeout_sec: int = 8,
    ) -> None:
        load_dotenv()
        self._api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self.cache_path = Path(cache_path)
        self.offline = offline
        self.enrich_private_mock = enrich_private_mock
        self.cache_ttl = timedelta(hours=cache_ttl_hours)
        self.timeout_sec = timeout_sec
        self._cache: dict[str, dict[str, Any]] = self._load_cache()

    def _load_cache(self) -> dict[str, dict[str, Any]]:
        if not self.cache_path.exists():
            return {}
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_cache(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(
            json.dumps(self._cache, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    def _get_cached(self, ip_str: str, now: datetime) -> dict[str, Any] | None:
        entry = self._cache.get(ip_str)
        if not isinstance(entry, dict):
            return None
        cached_at_str = entry.get("cached_at")
        intel_data = entry.get("data")
        if not cached_at_str or not isinstance(intel_data, dict):
            return None
        try:
            cached_at = parse_utc_timestamp(cached_at_str)
        except ValueError:
            return None

        if now - cached_at <= self.cache_ttl:
            result = dict(intel_data)
            result["cache_hit"] = True
            return result
        return None

    def _put_cache(self, ip_str: str, data: dict[str, Any], now: datetime) -> None:
        stored = dict(data)
        stored["cache_hit"] = False
        self._cache[ip_str] = {
            "cached_at": format_utc_timestamp(now),
            "data": stored,
        }
        self._save_cache()

    def lookup_ip(self, ip_str: str, *, now: datetime | None = None) -> dict[str, Any]:
        """Lookup threat intelligence for a single IP with caching and RFC1918 handling."""
        current_time = now or datetime.now(timezone.utc)
        public = is_public_ip(ip_str)

        if not public and not self.enrich_private_mock:
            return {
                "ip": ip_str,
                "is_public": False,
                "abuse_confidence_score": None,
                "total_reports": 0,
                "country_code": "PRIVATE",
                "isp": "RFC1918 / Non-Routable",
                "usage_type": "Private Network",
                "source": "skipped_private_ip",
                "cache_hit": False,
            }

        cached = self._get_cached(ip_str, current_time)
        if cached is not None:
            return cached

        if not public and self.enrich_private_mock:
            intel = _deterministic_mock_intel(ip_str, source="private_lab_mock")
            self._put_cache(ip_str, intel, current_time)
            return intel

        if self.offline:
            intel = _deterministic_mock_intel(ip_str, source="offline_mock")
            self._put_cache(ip_str, intel, current_time)
            return intel

        if not self._api_key or self._api_key == "your_abuseipdb_api_key_here":
            intel = _deterministic_mock_intel(ip_str, source="mock_missing_api_key")
            self._put_cache(ip_str, intel, current_time)
            return intel

        try:
            response = requests.get(
                ABUSEIPDB_CHECK_URL,
                headers={
                    "Key": self._api_key,
                    "Accept": "application/json",
                },
                params={
                    "ipAddress": ip_str,
                    "maxAgeInDays": 90,
                },
                timeout=self.timeout_sec,
            )
            response.raise_for_status()
            payload = response.json().get("data", {})
            intel = {
                "ip": payload.get("ipAddress", ip_str),
                "is_public": bool(payload.get("isPublic", True)),
                "abuse_confidence_score": payload.get("abuseConfidenceScore", 0),
                "total_reports": payload.get("totalReports", 0),
                "country_code": payload.get("countryCode") or "UNKNOWN",
                "isp": payload.get("isp") or "Unknown",
                "usage_type": payload.get("usageType") or "Unknown",
                "is_tor": bool(payload.get("isTor", False)),
                "source": "abuseipdb_live",
                "cache_hit": False,
            }
            self._put_cache(ip_str, intel, current_time)
            return intel
        except (requests.RequestException, ValueError):
            # Never expose API key or request headers in fallback metadata.
            return {
                "ip": ip_str,
                "is_public": True,
                "abuse_confidence_score": None,
                "total_reports": 0,
                "country_code": "UNKNOWN",
                "isp": "Lookup Failed",
                "usage_type": "Unknown",
                "is_tor": False,
                "source": "abuseipdb_error_fallback",
                "cache_hit": False,
            }

    def enrich_alerts(self, alerts: list[Alert]) -> list[Alert]:
        """Attach threat intelligence data to each alert in-place and return the list."""
        for alert in alerts:
            alert.threat_intel = self.lookup_ip(alert.source_ip)
        return alerts
