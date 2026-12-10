"""Stateful sliding-window and stateless signature correlation engine."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from datetime import datetime
from typing import Iterable

from src.models import Alert, Event, format_utc_timestamp, parse_utc_timestamp

_RECOMMENDATIONS: dict[str, list[str]] = {
    "RULE-BRUTE-001": [
        "Block or rate-limit the source IP at perimeter firewall / fail2ban / Windows Firewall.",
        "Verify SSH key-only authentication and disable root password login.",
        "Review targeted accounts for unauthorized MFA changes or lockouts.",
    ],
    "RULE-SPRAY-001": [
        "Block the source IP and check authentication logs for low-and-slow spraying across other hosts.",
        "Enforce account lockout thresholds, MFA, and banned-password policies.",
        "Audit all targeted accounts for successful authentications from anomalous IPs.",
    ],
    "RULE-COMPROMISE-001": [
        "CRITICAL: Immediately isolate or restrict the compromised host and block the source IP.",
        "Revoke active sessions, rotate credentials/SSH keys for the compromised account.",
        "Audit post-login commands, scheduled tasks, new users, and lateral movement indicators.",
    ],
    "RULE-WEB-SQLI": [
        "Block the attacking IP at the WAF/reverse proxy and inspect application DB logs for query execution.",
        "Verify parameterized queries / prepared statements on the targeted endpoint.",
        "Check for unauthorized data exfiltration or new admin accounts in the application database.",
    ],
    "RULE-WEB-XSS": [
        "Block the attacking IP at the WAF and verify whether the payload was reflected or stored.",
        "Ensure output encoding and Content-Security-Policy (CSP) headers are enforced.",
    ],
    "RULE-WEB-TRAVERSAL": [
        "Block the source IP and verify HTTP status/bytes returned to confirm no sensitive files were leaked.",
        "Enforce canonical path validation and strict web root chroot/permissions.",
    ],
    "RULE-WEB-SCANNER": [
        "Rate-limit or block the scanner IP and User-Agent at the edge WAF/Nginx.",
        "Review subsequent requests from the same IP for exploitation attempts against discovered paths.",
    ],
    "RULE-WEB-DIRBRUTE": [
        "Enable rate limiting / fail2ban on excessive HTTP 404 responses.",
        "Audit any non-404 responses (200/301/403) returned to the same source IP during the scan window.",
    ],
}

# Stateless web attack & reconnaissance signatures (applied to URL-decoded targets & UAs)
_SQLI_PATTERNS = [
    re.compile(r"union\s+(?:all\s+)?select\b", re.IGNORECASE),
    re.compile(r"(?:'|\"|`)\s*or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", re.IGNORECASE),
    re.compile(r"\bor\s+1\s*=\s*1\b", re.IGNORECASE),
    re.compile(r"(?:'|\")\s*;\s*(?:drop|select|insert|update|delete|exec)\b", re.IGNORECASE),
    re.compile(r"\b(?:sleep|benchmark)\s*\(\s*\d+", re.IGNORECASE),
    re.compile(r"\bwaitfor\s+delay\b", re.IGNORECASE),
]

_XSS_PATTERNS = [
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"\bon(?:error|load|mouseover|focus|click)\s*=", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(r"<\s*(?:img|svg|iframe|body)[^>]+on\w+\s*=", re.IGNORECASE),
]

_TRAVERSAL_PATTERNS = [
    re.compile(r"\.\./"),
    re.compile(r"\.\.\\"),
    re.compile(r"/etc/(?:passwd|shadow|hosts)", re.IGNORECASE),
    re.compile(r"(?:win\.ini|boot\.ini|system32)", re.IGNORECASE),
]

_SCANNER_RE = re.compile(
    r"\b(?:sqlmap|nikto|gobuster|dirbuster|nmap|ffuf|wfuzz|masscan|wpscan|nuclei|hydra)\b",
    re.IGNORECASE,
)


class RuleEngine:
    """Evaluates normalized Events against MITRE ATT&CK rules with alert deduplication."""

    def __init__(
        self,
        *,
        brute_force_threshold: int = 10,
        brute_force_window_sec: int = 60,
        spray_user_threshold: int = 5,
        spray_window_sec: int = 300,
        compromise_lookback_sec: int = 600,
        dirbrute_404_threshold: int = 30,
        dirbrute_window_sec: int = 60,
        dedup_cooldown_sec: int = 300,
        max_evidence_per_alert: int = 10,
    ) -> None:
        self.brute_force_threshold = brute_force_threshold
        self.brute_force_window_sec = brute_force_window_sec
        self.spray_user_threshold = spray_user_threshold
        self.spray_window_sec = spray_window_sec
        self.compromise_lookback_sec = compromise_lookback_sec
        self.dirbrute_404_threshold = dirbrute_404_threshold
        self.dirbrute_window_sec = dirbrute_window_sec
        self.dedup_cooldown_sec = dedup_cooldown_sec
        self.max_evidence_per_alert = max_evidence_per_alert

        # Sliding-window state per source_ip
        self._brute_windows: dict[str, deque[tuple[datetime, Event]]] = defaultdict(deque)
        self._spray_windows: dict[str, deque[tuple[datetime, Event]]] = defaultdict(deque)
        self._dirbrute_windows: dict[str, deque[tuple[datetime, Event]]] = defaultdict(deque)

        # Tracks last brute-force/spray alert timestamp per IP for FR-4 compromise correlation
        self._recent_attack_ips: dict[str, datetime] = {}

        # Deduplication tracking: (rule_id, source_ip) -> (anchor_ts, Alert)
        self._active_alerts: dict[tuple[str, str], tuple[datetime, Alert]] = {}
        self._emitted_alerts: list[Alert] = []
        self._alert_seq = 0

    def _next_alert_id(self) -> str:
        self._alert_seq += 1
        return f"ALT-{self._alert_seq:04d}"

    @staticmethod
    def _evict_expired(window: deque[tuple[datetime, Event]], current_ts: datetime, max_age_sec: int) -> None:
        while window and (current_ts - window[0][0]).total_seconds() > max_age_sec:
            window.popleft()

    def _record_alert(
        self,
        *,
        rule_id: str,
        rule_name: str,
        severity: str,
        mitre_tactic: str,
        mitre_technique_id: str,
        mitre_technique_name: str,
        event: Event,
        event_ts: datetime,
        description: str,
        related_events: Iterable[Event] = (),
    ) -> None:
        """Emit a new alert or merge into an active alert within the cooldown window."""
        key = (rule_id, event.source_ip)
        ts_iso = format_utc_timestamp(event_ts)

        existing = self._active_alerts.get(key)
        if existing is not None:
            anchor_ts, alert = existing
            if (event_ts - anchor_ts).total_seconds() <= self.dedup_cooldown_sec:
                alert.event_count += 1
                alert.last_seen = ts_iso
                if event.host and event.host not in alert.affected_hosts:
                    alert.affected_hosts.append(event.host)
                if event.username and event.username not in alert.affected_users:
                    alert.affected_users.append(event.username)
                if event.log_source and event.log_source not in alert.log_sources:
                    alert.log_sources.append(event.log_source)
                if len(alert.evidence) < self.max_evidence_per_alert and event.raw_log not in alert.evidence:
                    alert.evidence.append(event.raw_log)
                return

        hosts: list[str] = []
        users: list[str] = []
        sources: list[str] = []
        evidence: list[str] = []

        for item in [*related_events, event]:
            if item.host and item.host not in hosts:
                hosts.append(item.host)
            if item.username and item.username not in users:
                users.append(item.username)
            if item.log_source and item.log_source not in sources:
                sources.append(item.log_source)
            if len(evidence) < self.max_evidence_per_alert and item.raw_log not in evidence:
                evidence.append(item.raw_log)

        alert = Alert(
            alert_id=self._next_alert_id(),
            rule_id=rule_id,
            rule_name=rule_name,
            severity=severity,
            mitre_tactic=mitre_tactic,
            mitre_technique_id=mitre_technique_id,
            mitre_technique_name=mitre_technique_name,
            source_ip=event.source_ip,
            description=description,
            first_seen=ts_iso,
            last_seen=ts_iso,
            event_count=1,
            affected_hosts=hosts,
            affected_users=users,
            log_sources=sources,
            evidence=evidence,
            recommended_actions=list(_RECOMMENDATIONS.get(rule_id, [])),
        )
        self._active_alerts[key] = (event_ts, alert)
        self._emitted_alerts.append(alert)

    def _evaluate_auth_event(self, event: Event, event_ts: datetime) -> None:
        ip = event.source_ip

        if event.event_type == "auth_failure":
            # FR-2: Brute Force (>=10 failed auth events in 60s)
            bf_win = self._brute_windows[ip]
            bf_win.append((event_ts, event))
            self._evict_expired(bf_win, event_ts, self.brute_force_window_sec)

            if len(bf_win) >= self.brute_force_threshold:
                self._recent_attack_ips[ip] = event_ts
                self._record_alert(
                    rule_id="RULE-BRUTE-001",
                    rule_name="SSH / Windows Brute Force Attack",
                    severity="High",
                    mitre_tactic="Credential Access",
                    mitre_technique_id="T1110.001",
                    mitre_technique_name="Brute Force: Password Guessing",
                    event=event,
                    event_ts=event_ts,
                    description=(
                        f"{len(bf_win)} failed authentication attempts from {ip} "
                        f"within {self.brute_force_window_sec}s ({event.log_source})."
                    ),
                    related_events=[ev for _, ev in bf_win],
                )

            # FR-3: Password Spraying (>=5 distinct usernames in 5 minutes)
            spray_win = self._spray_windows[ip]
            spray_win.append((event_ts, event))
            self._evict_expired(spray_win, event_ts, self.spray_window_sec)

            distinct_users = {
                ev.username.lower()
                for _, ev in spray_win
                if ev.username and ev.username.lower() != "unknown"
            }
            if len(distinct_users) >= self.spray_user_threshold:
                self._recent_attack_ips[ip] = event_ts
                self._record_alert(
                    rule_id="RULE-SPRAY-001",
                    rule_name="Password Spraying Detected",
                    severity="High",
                    mitre_tactic="Credential Access",
                    mitre_technique_id="T1110.003",
                    mitre_technique_name="Brute Force: Password Spraying",
                    event=event,
                    event_ts=event_ts,
                    description=(
                        f"{len(distinct_users)} distinct usernames targeted from {ip} "
                        f"within {self.spray_window_sec}s."
                    ),
                    related_events=[ev for _, ev in spray_win],
                )

        elif event.event_type == "auth_success":
            # FR-4: Successful login from IP that triggered brute-force or spray within 10 mins
            last_attack_ts = self._recent_attack_ips.get(ip)
            if last_attack_ts is not None:
                elapsed = (event_ts - last_attack_ts).total_seconds()
                if 0 <= elapsed <= self.compromise_lookback_sec:
                    self._record_alert(
                        rule_id="RULE-COMPROMISE-001",
                        rule_name="Post-Brute-Force Successful Authentication",
                        severity="Critical",
                        mitre_tactic="Initial Access",
                        mitre_technique_id="T1078",
                        mitre_technique_name="Valid Accounts",
                        event=event,
                        event_ts=event_ts,
                        description=(
                            f"Successful login for user '{event.username or 'unknown'}' on {event.host} "
                            f"from {ip} {int(elapsed)}s after brute-force/spraying activity."
                        ),
                    )

    def _evaluate_web_event(self, event: Event, event_ts: datetime) -> None:
        target = event.resource or ""
        ua = event.user_agent or ""
        combined = f"{target} {ua}"

        # Stateless Web Exploit & Recon Rules (FR-5)
        if any(pat.search(target) for pat in _SQLI_PATTERNS):
            self._record_alert(
                rule_id="RULE-WEB-SQLI",
                rule_name="SQL Injection Attempt",
                severity="High",
                mitre_tactic="Initial Access",
                mitre_technique_id="T1190",
                mitre_technique_name="Exploit Public-Facing Application",
                event=event,
                event_ts=event_ts,
                description=f"SQL injection payload detected from {event.source_ip} targeting {target}.",
            )

        if any(pat.search(target) for pat in _XSS_PATTERNS):
            self._record_alert(
                rule_id="RULE-WEB-XSS",
                rule_name="Cross-Site Scripting (XSS) Attempt",
                severity="High",
                mitre_tactic="Initial Access",
                mitre_technique_id="T1190",
                mitre_technique_name="Exploit Public-Facing Application",
                event=event,
                event_ts=event_ts,
                description=f"XSS payload detected from {event.source_ip} targeting {target}.",
            )

        if any(pat.search(target) for pat in _TRAVERSAL_PATTERNS):
            self._record_alert(
                rule_id="RULE-WEB-TRAVERSAL",
                rule_name="Path Traversal Attempt",
                severity="High",
                mitre_tactic="Initial Access",
                mitre_technique_id="T1190",
                mitre_technique_name="Exploit Public-Facing Application",
                event=event,
                event_ts=event_ts,
                description=f"Path traversal pattern detected from {event.source_ip} targeting {target}.",
            )

        if scanner_match := _SCANNER_RE.search(combined):
            self._record_alert(
                rule_id="RULE-WEB-SCANNER",
                rule_name="Offensive Web Scanner Detected",
                severity="Medium",
                mitre_tactic="Reconnaissance",
                mitre_technique_id="T1595",
                mitre_technique_name="Active Scanning",
                event=event,
                event_ts=event_ts,
                description=(
                    f"Offensive tool signature ('{scanner_match.group(0)}') observed "
                    f"from {event.source_ip} against {target}."
                ),
            )

        # Stateful Directory Bruteforcing (>=30 HTTP 404 responses in 60s)
        if event.status == "404":
            dir_win = self._dirbrute_windows[event.source_ip]
            dir_win.append((event_ts, event))
            self._evict_expired(dir_win, event_ts, self.dirbrute_window_sec)
            if len(dir_win) >= self.dirbrute_404_threshold:
                self._record_alert(
                    rule_id="RULE-WEB-DIRBRUTE",
                    rule_name="Directory Bruteforce Enumeration",
                    severity="Medium",
                    mitre_tactic="Reconnaissance",
                    mitre_technique_id="T1595.003",
                    mitre_technique_name="Active Scanning: Wordlist Scanning",
                    event=event,
                    event_ts=event_ts,
                    description=(
                        f"{len(dir_win)} HTTP 404 responses from {event.source_ip} "
                        f"within {self.dirbrute_window_sec}s."
                    ),
                    related_events=[ev for _, ev in dir_win],
                )

    def process_events(self, events: Iterable[Event]) -> list[Alert]:
        """Sort normalized events chronologically and evaluate all detection rules."""
        sorted_events = sorted(events, key=lambda ev: parse_utc_timestamp(ev.timestamp))

        for event in sorted_events:
            event_ts = parse_utc_timestamp(event.timestamp)
            if event.event_type in ("auth_failure", "auth_success"):
                self._evaluate_auth_event(event, event_ts)
            elif event.event_type == "http_request":
                self._evaluate_web_event(event, event_ts)

        return list(self._emitted_alerts)
