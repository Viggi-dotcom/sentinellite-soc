"""Alert exporter (JSON/CSV) and automated Markdown Tier-1 Incident Ticket generator."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Iterable

from src.models import Alert

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value: object) -> str:
    """Sanitize string cells against CSV formula injection while preserving readability."""
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def _safe_markdown_block(lines: Iterable[str]) -> str:
    """Prevent fenced code block breakout from untrusted raw log lines."""
    sanitized = [line.replace("```", "'''") for line in lines]
    return "\n".join(sanitized) if sanitized else "(no sample evidence captured)"


def export_alerts_json(alerts: list[Alert], output_path: str | Path) -> Path:
    """Export all alerts to a structured JSON file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    severity_counts: dict[str, int] = {}
    for alert in alerts:
        severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1

    payload = {
        "total_alerts": len(alerts),
        "severity_breakdown": severity_counts,
        "alerts": [alert.to_dict() for alert in alerts],
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def export_alerts_csv(alerts: list[Alert], output_path: str | Path) -> Path:
    """Export all alerts to a flat CSV file suitable for SIEM/spreadsheet ingestion."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "alert_id",
        "severity",
        "rule_id",
        "rule_name",
        "mitre_tactic",
        "mitre_technique_id",
        "mitre_technique_name",
        "source_ip",
        "first_seen",
        "last_seen",
        "event_count",
        "affected_hosts",
        "affected_users",
        "log_sources",
        "abuse_confidence_score",
        "intel_country",
        "intel_isp",
        "intel_source",
        "description",
    ]

    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for alert in alerts:
            intel = alert.threat_intel or {}
            writer.writerow(
                {
                    "alert_id": _safe_csv_cell(alert.alert_id),
                    "severity": _safe_csv_cell(alert.severity),
                    "rule_id": _safe_csv_cell(alert.rule_id),
                    "rule_name": _safe_csv_cell(alert.rule_name),
                    "mitre_tactic": _safe_csv_cell(alert.mitre_tactic),
                    "mitre_technique_id": _safe_csv_cell(alert.mitre_technique_id),
                    "mitre_technique_name": _safe_csv_cell(alert.mitre_technique_name),
                    "source_ip": _safe_csv_cell(alert.source_ip),
                    "first_seen": _safe_csv_cell(alert.first_seen),
                    "last_seen": _safe_csv_cell(alert.last_seen),
                    "event_count": alert.event_count,
                    "affected_hosts": _safe_csv_cell(", ".join(alert.affected_hosts)),
                    "affected_users": _safe_csv_cell(", ".join(alert.affected_users)),
                    "log_sources": _safe_csv_cell(", ".join(alert.log_sources)),
                    "abuse_confidence_score": _safe_csv_cell(intel.get("abuse_confidence_score", "")),
                    "intel_country": _safe_csv_cell(intel.get("country_code", "")),
                    "intel_isp": _safe_csv_cell(intel.get("isp", "")),
                    "intel_source": _safe_csv_cell(intel.get("source", "")),
                    "description": _safe_csv_cell(alert.description),
                }
            )
    return path


def render_incident_ticket(alert: Alert) -> str:
    """Render a Markdown Tier-1 SOC Incident Ticket for a High/Critical alert."""
    intel = alert.threat_intel or {}
    score = intel.get("abuse_confidence_score")
    score_str = f"{score}/100" if score is not None else "N/A (Private/Unenriched)"
    escalation_status = (
        "IMMEDIATE TIER-2 ESCALATION REQUIRED"
        if alert.severity == "Critical"
        else "Tier-1 Investigation & Containment Recommended"
    )
    hosts_str = ", ".join(alert.affected_hosts) if alert.affected_hosts else "Unknown"
    users_str = ", ".join(alert.affected_users) if alert.affected_users else "None observed"
    sources_str = ", ".join(alert.log_sources) if alert.log_sources else "Unknown"
    actions_md = "\n".join(f"- [ ] {step}" for step in alert.recommended_actions) or "- [ ] Review raw evidence and block malicious IP if confirmed."
    evidence_block = _safe_markdown_block(alert.evidence)

    return f"""# Tier-1 SOC Incident Ticket: {alert.alert_id}

| Field | Value |
| :--- | :--- |
| **Alert ID** | `{alert.alert_id}` |
| **Rule** | `{alert.rule_id}` — {alert.rule_name} |
| **Severity** | **{alert.severity.upper()}** |
| **Triage Status** | {escalation_status} |
| **MITRE ATT&CK** | `{alert.mitre_technique_id}` — {alert.mitre_technique_name} ({alert.mitre_tactic}) |
| **Source IP (IOC)** | `{alert.source_ip}` |
| **Log Sources** | `{sources_str}` |

## 1. Incident Summary
{alert.description}

## 2. Attack Timeline
- **First Seen (UTC):** `{alert.first_seen}`
- **Last Seen (UTC):** `{alert.last_seen}`
- **Aggregated Event / Trigger Count:** `{alert.event_count}`

## 3. Affected Assets & Accounts
- **Affected Hosts:** `{hosts_str}`
- **Targeted / Affected Users:** `{users_str}`

## 4. Threat Intelligence (IOC Enrichment)
- **AbuseIPDB Confidence Score:** `{score_str}`
- **Total Abuse Reports:** `{intel.get("total_reports", 0)}`
- **Country / Network:** `{intel.get("country_code", "UNKNOWN")}` / `{intel.get("isp", "Unknown")}`
- **Usage Type:** `{intel.get("usage_type", "Unknown")}`
- **Enrichment Source:** `{intel.get("source", "none")}` (Cache Hit: `{intel.get("cache_hit", False)}`)

## 5. Raw Log Evidence Sample
```text
{evidence_block}
```

## 6. Recommended Tier-1 Containment & Escalation Steps
{actions_md}
"""


def generate_incident_tickets(
    alerts: list[Alert],
    tickets_dir: str | Path,
    *,
    severities: tuple[str, ...] = ("High", "Critical"),
) -> list[Path]:
    """Generate Markdown incident tickets for High and Critical alerts."""
    target_dir = Path(tickets_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    for alert in alerts:
        if alert.severity not in severities:
            continue
        safe_rule = alert.rule_id.replace("/", "_").replace(" ", "_")
        ticket_path = target_dir / f"{alert.alert_id}_{safe_rule}.md"
        ticket_path.write_text(render_incident_ticket(alert), encoding="utf-8")
        generated.append(ticket_path)

    return generated
