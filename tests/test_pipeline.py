"""Unit and integration tests for SentinelLite SOC."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from src.cli import run_pipeline
from src.engine.enricher import ThreatIntelEnricher, is_public_ip
from src.engine.rules import RuleEngine
from src.models import Event
from src.parsers.linux_auth import parse_linux_auth_line, parse_linux_auth_lines
from src.parsers.web_access import parse_web_access_line
from src.parsers.windows_events import parse_windows_events_file
from src.reporter import export_alerts_csv, export_alerts_json, generate_incident_tickets


def test_linux_auth_year_rollover_and_malformed_lines() -> None:
    lines = [
        "Dec 31 23:59:50 srv1 sshd[101]: Failed password for root from 203.0.113.10 port 44100 ssh2",
        "CORRUPTED LINE NO HEADER",
        "Dec 31 23:59:55 srv1 sshd[102]: Failed password for invalid user admin from bad_ip port 44101 ssh2",
        "Jan  1 00:00:05 srv1 sshd[103]: Accepted password for ops from 203.0.113.10 port 44102 ssh2",
    ]
    events = parse_linux_auth_lines(lines, reference_year=2026)

    assert len(events) == 2
    assert events[0].timestamp == "2026-12-31T23:59:50Z"
    assert events[0].event_type == "auth_failure"
    assert events[1].timestamp == "2027-01-01T00:00:05Z"
    assert events[1].event_type == "auth_success"

    # Sliding-window delta across year rollover must be exactly 15 seconds.
    delta = (events[1].parsed_timestamp - events[0].parsed_timestamp).total_seconds()
    assert delta == 15.0


def test_linux_auth_historical_december_when_run_in_january() -> None:
    ref_date = datetime(2027, 1, 2, 10, 0, 0, tzinfo=timezone.utc)
    event, resolved_year, _ = parse_linux_auth_line(
        "Dec 30 12:00:00 srv1 sshd[99]: Failed password for root from 203.0.113.5 port 2222 ssh2",
        reference_date=ref_date,
    )
    assert event is not None
    assert resolved_year == 2026
    assert event.timestamp == "2026-12-30T12:00:00Z"


def test_web_access_url_decoding_and_timezone_conversion() -> None:
    sqli_line = (
        '198.51.100.20 - - [10/Dec/2026:19:52:05 +0530] '
        '"GET /login?user=admin%27%20OR%201%3D1 HTTP/1.1" 200 1420 "-" "sqlmap/1.7"'
    )
    xss_line = (
        '198.51.100.20 - - [10/Dec/2026:14:23:00 +0000] '
        '"GET /profile?bio=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 500 "-" "Mozilla/5.0"'
    )
    trav_line = (
        '198.51.100.20 - - [10/Dec/2026:14:24:00 +0000] '
        '"GET /dl?f=%2e%2e%2f%2e%2e%2fetc%2fpasswd HTTP/1.1" 403 120 "-" "curl/8.0"'
    )
    double_encoded = (
        '198.51.100.20 - - [10/Dec/2026:14:25:00 +0000] '
        '"GET /search?q=%2527%2520OR%25201%253D1 HTTP/1.1" 200 300 "-" "Mozilla/5.0"'
    )

    ev_sqli = parse_web_access_line(sqli_line)
    ev_xss = parse_web_access_line(xss_line)
    ev_trav = parse_web_access_line(trav_line)
    ev_dbl = parse_web_access_line(double_encoded)
    ev_bad = parse_web_access_line("not a valid access log line")

    assert ev_bad is None
    assert ev_sqli is not None and ev_sqli.timestamp == "2026-12-10T14:22:05Z"
    assert "admin' OR 1=1" in ev_sqli.resource
    assert ev_xss is not None and "<script>alert(1)</script>" in ev_xss.resource
    assert ev_trav is not None and "../../etc/passwd" in ev_trav.resource
    assert ev_dbl is not None and "' OR 1=1" in ev_dbl.resource


def test_windows_events_csv_and_json(tmp_path: Path) -> None:
    json_path = tmp_path / "win_events.json"
    json_path.write_text(
        json.dumps(
            [
                {
                    "TimeCreated": "2026-12-10T14:25:01Z",
                    "EventID": 4625,
                    "Computer": "DC01.local",
                    "TargetUserName": "Administrator",
                    "IpAddress": "203.0.113.88",
                },
                {
                    "TimeCreated": "2026-12-10T14:25:30Z",
                    "EventID": 4624,
                    "Computer": "DC01.local",
                    "Message": "An account was logged on. Account Name: Administrator Source Network Address: 203.0.113.88",
                },
                {"TimeCreated": "BAD", "EventID": 4625, "IpAddress": "203.0.113.88"},
            ]
        ),
        encoding="utf-8",
    )

    events = parse_windows_events_file(json_path)
    assert len(events) == 2
    assert events[0].event_type == "auth_failure"
    assert events[0].username == "Administrator"
    assert events[1].event_type == "auth_success"
    assert events[1].source_ip == "203.0.113.88"


def test_rule_engine_bruteforce_compromise_and_deduplication() -> None:
    base = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)
    events: list[Event] = []

    # 12 failed attempts in 22 seconds -> triggers RULE-BRUTE-001 at #10, deduplicates #11 & #12
    for i in range(12):
        ts = (base + timedelta(seconds=i * 2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        events.append(
            Event(
                timestamp=ts,
                source_ip="203.0.113.50",
                username="ubuntu",
                event_type="auth_failure",
                status="failure",
                resource="sshd",
                raw_log=f"Failed password #{i}",
                log_source="linux_auth",
                host="app-01",
            )
        )

    # Successful login 120s later -> triggers Critical RULE-COMPROMISE-001
    events.append(
        Event(
            timestamp=(base + timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            source_ip="203.0.113.50",
            username="ubuntu",
            event_type="auth_success",
            status="success",
            resource="sshd",
            raw_log="Accepted password for ubuntu",
            log_source="linux_auth",
            host="app-01",
        )
    )

    alerts = RuleEngine().process_events(events)
    rule_ids = [a.rule_id for a in alerts]
    assert rule_ids == ["RULE-BRUTE-001", "RULE-COMPROMISE-001"]
    assert alerts[0].severity == "High"
    assert alerts[0].event_count == 3  # Triggered on events 10, 11, 12 -> 1 alert + 2 deduped
    assert alerts[1].severity == "Critical"
    assert alerts[1].mitre_technique_id == "T1078"


def test_rule_engine_password_spraying_vs_single_user() -> None:
    base = datetime(2026, 12, 10, 11, 0, 0, tzinfo=timezone.utc)
    users = ["alice", "bob", "charlie", "dave", "eve"]
    events = [
        Event(
            timestamp=(base + timedelta(seconds=i * 45)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            source_ip="198.51.100.99",
            username=u,
            event_type="auth_failure",
            status="failure",
            resource="sshd",
            raw_log=f"Failed password for {u}",
            log_source="linux_auth",
            host="bastion-01",
        )
        for i, u in enumerate(users)
    ]

    alerts = RuleEngine().process_events(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-SPRAY-001"
    assert alerts[0].mitre_technique_id == "T1110.003"


def test_rule_engine_web_attacks_and_dirbrute() -> None:
    base = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    events: list[Event] = []

    for i in range(30):
        events.append(
            Event(
                timestamp=(base + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                source_ip="198.51.100.15",
                username=None,
                event_type="http_request",
                status="404",
                resource=f"/dir{i}",
                raw_log=f"GET /dir{i} 404",
                log_source="web_access",
                user_agent="gobuster/3.6",
            )
        )

    events.append(
        parse_web_access_line(
            '198.51.100.15 - - [10/Dec/2026:12:00:40 +0000] "GET /item?id=1%27%20OR%201%3D1 HTTP/1.1" 200 100 "-" "Mozilla/5.0"'
        )
    )
    events.append(
        parse_web_access_line(
            '198.51.100.15 - - [10/Dec/2026:12:00:41 +0000] "GET /q?s=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 100 "-" "Mozilla/5.0"'
        )
    )
    events.append(
        parse_web_access_line(
            '198.51.100.15 - - [10/Dec/2026:12:00:42 +0000] "GET /f?p=%2e%2e%2fetc%2fpasswd HTTP/1.1" 403 100 "-" "Mozilla/5.0"'
        )
    )

    alerts = RuleEngine().process_events(events)
    rule_ids = {a.rule_id for a in alerts}
    assert {
        "RULE-WEB-SCANNER",
        "RULE-WEB-DIRBRUTE",
        "RULE-WEB-SQLI",
        "RULE-WEB-XSS",
        "RULE-WEB-TRAVERSAL",
    }.issubset(rule_ids)


def test_threat_intel_enricher_private_skip_cache_and_live_mock(tmp_path: Path, monkeypatch) -> None:
    cache_file = tmp_path / "intel_cache.json"
    assert not is_public_ip("192.168.56.101")
    assert is_public_ip("185.220.101.42")

    # Private IP skipped by default
    enricher = ThreatIntelEnricher(cache_path=cache_file, offline=True, enrich_private_mock=False)
    priv_res = enricher.lookup_ip("192.168.56.101")
    assert priv_res["source"] == "skipped_private_ip"
    assert priv_res["abuse_confidence_score"] is None

    # Private IP mock-enriched when flag enabled
    lab_enricher = ThreatIntelEnricher(cache_path=cache_file, offline=True, enrich_private_mock=True)
    lab_res = lab_enricher.lookup_ip("192.168.56.101")
    assert lab_res["source"] == "private_lab_mock"
    assert isinstance(lab_res["abuse_confidence_score"], int)

    # Live AbuseIPDB call + 24h cache hit verification
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test_secret_key_never_logged")
    live_enricher = ThreatIntelEnricher(cache_path=cache_file, offline=False)

    mock_response = Mock()
    mock_response.raise_for_status = Mock()
    mock_response.json.return_value = {
        "data": {
            "ipAddress": "185.220.101.42",
            "isPublic": True,
            "abuseConfidenceScore": 92,
            "totalReports": 44,
            "countryCode": "NL",
            "isp": "Example Host",
            "usageType": "Data Center",
            "isTor": False,
        }
    }

    t0 = datetime(2026, 12, 10, 15, 0, 0, tzinfo=timezone.utc)
    with patch("src.engine.enricher.requests.get", return_value=mock_response) as mock_get:
        first = live_enricher.lookup_ip("185.220.101.42", now=t0)
        second = live_enricher.lookup_ip("185.220.101.42", now=t0 + timedelta(hours=2))
        assert mock_get.call_count == 1
        assert first["abuse_confidence_score"] == 92
        assert first["cache_hit"] is False
        assert second["cache_hit"] is True

        # Expired after 25 hours -> fetches again
        third = live_enricher.lookup_ip("185.220.101.42", now=t0 + timedelta(hours=25))
        assert mock_get.call_count == 2
        assert third["cache_hit"] is False

    # Ensure API key never leaked into cache file
    assert "test_secret_key_never_logged" not in cache_file.read_text(encoding="utf-8")


def test_reporter_and_full_sample_pipeline(tmp_path: Path) -> None:
    project_root = Path(__file__).resolve().parent.parent
    sample_dir = project_root / "sample_logs"
    out_dir = tmp_path / "out"
    cache_path = tmp_path / "cache" / "intel.json"

    events, alerts, artifacts = run_pipeline(
        log_type="all",
        input_path=sample_dir,
        offline=True,
        enrich_private_mock=True,
        output_dir=out_dir,
        cache_path=cache_path,
    )

    assert len(events) > 50
    rule_ids = {a.rule_id for a in alerts}
    assert {
        "RULE-WEB-SCANNER",
        "RULE-WEB-DIRBRUTE",
        "RULE-WEB-SQLI",
        "RULE-WEB-XSS",
        "RULE-WEB-TRAVERSAL",
        "RULE-BRUTE-001",
        "RULE-SPRAY-001",
        "RULE-COMPROMISE-001",
    }.issubset(rule_ids)

    json_path = Path(artifacts["json"])
    csv_path = Path(artifacts["csv"])
    tickets = list(artifacts["tickets"])

    assert json_path.exists()
    assert csv_path.exists()
    assert len(tickets) >= 5  # High and Critical alerts only

    json_data = json.loads(json_path.read_text(encoding="utf-8"))
    assert json_data["total_alerts"] == len(alerts)

    with csv_path.open("r", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == len(alerts)

    # Verify ticket Markdown contains MITRE & IOC sections
    sample_ticket = tickets[0].read_text(encoding="utf-8")
    assert "## 4. Threat Intelligence (IOC Enrichment)" in sample_ticket
    assert "## 6. Recommended Tier-1 Containment & Escalation Steps" in sample_ticket


def test_csv_formula_sanitization(tmp_path: Path) -> None:
    from src.models import Alert

    alert = Alert(
        alert_id="ALT-0001",
        rule_id="RULE-WEB-SQLI",
        rule_name="SQL Injection Attempt",
        severity="High",
        mitre_tactic="Initial Access",
        mitre_technique_id="T1190",
        mitre_technique_name="Exploit Public-Facing Application",
        source_ip="198.51.100.1",
        description="=HYPERLINK(\"http://evil\",\"click\")",
        first_seen="2026-12-10T00:00:00Z",
        last_seen="2026-12-10T00:00:00Z",
    )
    csv_out = export_alerts_csv([alert], tmp_path / "alerts.csv")
    export_alerts_json([alert], tmp_path / "alerts.json")
    generate_incident_tickets([alert], tmp_path / "tickets")
    with csv_out.open("r", encoding="utf-8") as handle:
        row = next(csv.DictReader(handle))
    assert row["description"].startswith("'=")
