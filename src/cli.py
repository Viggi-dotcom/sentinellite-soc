"""Command-line entry point for the SentinelLite SOC log monitoring and triage pipeline."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence

from src.engine.enricher import ThreatIntelEnricher
from src.engine.rules import RuleEngine
from src.models import Alert, Event
from src.parsers.linux_auth import parse_linux_auth_file
from src.parsers.web_access import parse_web_access_file
from src.parsers.windows_events import parse_windows_events_file
from src.reporter import export_alerts_csv, export_alerts_json, generate_incident_tickets

DEFAULT_SAMPLE_LOGS = {
    "linux": Path("sample_logs/simulated_auth.log"),
    "web": Path("sample_logs/simulated_access.log"),
    "windows": Path("sample_logs/simulated_win_sec.csv"),
}


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="sentinellite",
        description=(
            "SentinelLite SOC: Multi-format log ingestion, MITRE ATT&CK correlation, "
            "AbuseIPDB enrichment, and automated Tier-1 incident ticketing."
        ),
    )
    parser.add_argument(
        "--log-type",
        choices=["linux", "web", "windows", "all"],
        default="all",
        help="Type of log to ingest (default: all).",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help=(
            "Path to a log file (for linux/web/windows) or directory (for all). "
            "Defaults to sample_logs/."
        ),
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Run threat intelligence enrichment in offline mock mode (no API calls).",
    )
    parser.add_argument(
        "--enrich-private-mock",
        action="store_true",
        help="Enable mock threat intelligence enrichment for RFC1918 private lab IPs.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("output"),
        help="Directory for alerts.json, alerts.csv, and Markdown tickets (default: output).",
    )
    parser.add_argument(
        "--cache-path",
        type=Path,
        default=Path("cache/intel_cache.json"),
        help="Path to the 24h threat intelligence JSON cache (default: cache/intel_cache.json).",
    )
    return parser


def ingest_logs(log_type: str, input_path: Path | None) -> list[Event]:
    """Ingest and normalize logs based on selected log_type and input path."""
    events: list[Event] = []

    if log_type == "linux":
        target = input_path or DEFAULT_SAMPLE_LOGS["linux"]
        events.extend(parse_linux_auth_file(target))
    elif log_type == "web":
        target = input_path or DEFAULT_SAMPLE_LOGS["web"]
        events.extend(parse_web_access_file(target))
    elif log_type == "windows":
        target = input_path or DEFAULT_SAMPLE_LOGS["windows"]
        events.extend(parse_windows_events_file(target))
    elif log_type == "all":
        base_dir = input_path if input_path is not None else Path("sample_logs")
        if base_dir.is_file():
            raise ValueError("--input must be a directory when --log-type is 'all'")
        auth_file = base_dir / "simulated_auth.log"
        access_file = base_dir / "simulated_access.log"
        win_csv = base_dir / "simulated_win_sec.csv"
        win_json = base_dir / "simulated_win_sec.json"

        if auth_file.exists():
            events.extend(parse_linux_auth_file(auth_file))
        if access_file.exists():
            events.extend(parse_web_access_file(access_file))
        if win_csv.exists():
            events.extend(parse_windows_events_file(win_csv))
        elif win_json.exists():
            events.extend(parse_windows_events_file(win_json))

    return events


def run_pipeline(
    *,
    log_type: str = "all",
    input_path: Path | None = None,
    offline: bool = False,
    enrich_private_mock: bool = False,
    output_dir: Path = Path("output"),
    cache_path: Path = Path("cache/intel_cache.json"),
) -> tuple[list[Event], list[Alert], dict[str, object]]:
    """Execute the full SOC ingestion, correlation, enrichment, and reporting pipeline."""
    events = ingest_logs(log_type, input_path)
    engine = RuleEngine()
    alerts = engine.process_events(events)

    enricher = ThreatIntelEnricher(
        cache_path=cache_path,
        offline=offline,
        enrich_private_mock=enrich_private_mock,
    )
    enricher.enrich_alerts(alerts)

    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = export_alerts_json(alerts, output_dir / "alerts.json")
    csv_path = export_alerts_csv(alerts, output_dir / "alerts.csv")
    ticket_paths = generate_incident_tickets(alerts, output_dir / "tickets")

    artifacts = {
        "json": json_path,
        "csv": csv_path,
        "tickets": ticket_paths,
    }
    return events, alerts, artifacts


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    events, alerts, artifacts = run_pipeline(
        log_type=args.log_type,
        input_path=args.input,
        offline=args.offline,
        enrich_private_mock=args.enrich_private_mock,
        output_dir=args.output_dir,
        cache_path=args.cache_path,
    )

    print(f"[+] Ingested {len(events)} normalized events.")
    print(f"[+] Generated {len(alerts)} deduplicated security alerts:")
    for alert in alerts:
        score = alert.threat_intel.get("abuse_confidence_score")
        intel_note = f"AbuseScore={score}" if score is not None else "AbuseScore=N/A"
        print(
            f"    - [{alert.severity.upper()}] {alert.alert_id} ({alert.rule_id} / "
            f"{alert.mitre_technique_id}) | IP={alert.source_ip} | "
            f"Count={alert.event_count} | {intel_note}"
        )

    print(f"[+] JSON Export : {artifacts['json']}")
    print(f"[+] CSV Export  : {artifacts['csv']}")
    print(f"[+] Tickets ({len(artifacts['tickets'])}): {args.output_dir / 'tickets'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
