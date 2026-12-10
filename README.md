# SentinelLite SOC

[![CI](https://github.com/your-username/sentinellite-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/your-username/sentinellite-soc/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

A Python-based **Tier-1 SOC log ingestion, correlation, threat-intelligence enrichment, and incident ticketing pipeline**. SentinelLite SOC normalizes heterogeneous security logs into a unified schema, detects active attack patterns mapped to **MITRE ATT&CK**, enriches malicious IPs via **AbuseIPDB** (with 24-hour local JSON caching and an offline mock mode), deduplicates noisy alerts, and generates structured **JSON/CSV** exports alongside **Markdown Tier-1 Incident Tickets**.

---

## Architecture & Pipeline Flow

```text
Raw Logs (auth.log / access.log / Win Security CSV|JSON)
   │
   ▼
Log Normalizers (src/parsers/)  ──► Unified Event Dataclass (UTC ISO-8601)
   │
   ▼
Rule Engine (src/engine/rules.py)
   ├─ Stateless Signatures (SQLi, XSS, Path Traversal, Offensive Scanners)
   ├─ Sliding-Window Correlation (deque: Brute Force, Spraying, Dir Brute)
   ├─ Cross-Stage Compromise Detection (Post-Brute-Force Login -> Critical)
   └─ Cooldown Deduplicator (5-min suppression per rule_id + source_ip)
   │
   ▼
Threat Intel Enricher (src/engine/enricher.py)
   ├─ RFC1918 Private IP Filter (--enrich-private-mock for lab mode)
   ├─ 24h Local Cache (cache/intel_cache.json)
   └─ AbuseIPDB API v2 / Offline Mock (--offline)
   │
   ▼
Outputs (src/reporter.py)
   ├─ alerts.json
   ├─ alerts.csv
   └─ Markdown Tier-1 Incident Tickets (High & Critical alerts)
```

---

## Implemented Detection Rules (MITRE ATT&CK)

| Rule ID | Detection | Logic / Threshold | Severity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| `RULE-BRUTE-001` | SSH / Windows Brute Force | `>= 10` failed auth events from 1 IP in `60s` | **High** | `T1110.001` |
| `RULE-SPRAY-001` | Password Spraying | `>= 5` distinct usernames failed from 1 IP in `5m` | **High** | `T1110.003` |
| `RULE-COMPROMISE-001` | Post-Brute-Force Login | Successful login from an IP within `10m` of brute force/spray | **Critical** | `T1078` |
| `RULE-WEB-SQLI` | SQL Injection | URL-decoded `UNION SELECT`, `' OR 1=1`, `SLEEP()`, etc. | **High** | `T1190` |
| `RULE-WEB-XSS` | Cross-Site Scripting | URL-decoded `<script>`, `onerror=`, `javascript:` | **High** | `T1190` |
| `RULE-WEB-TRAVERSAL` | Path Traversal | URL-decoded `../`, `..\`, `/etc/passwd`, `win.ini` | **High** | `T1190` |
| `RULE-WEB-SCANNER` | Offensive Scanner | `sqlmap`, `nikto`, `gobuster`, `nmap`, `ffuf`, `nuclei`, etc. | **Medium** | `T1595` |
| `RULE-WEB-DIRBRUTE` | Directory Bruteforce | `>= 30` HTTP `404` responses from 1 IP in `60s` | **Medium** | `T1595.003` |

---

## Quick Start

### 1. Clone & Install
```bash
git clone https://github.com/your-username/sentinellite-soc.git
cd sentinellite-soc
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS:        source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure API Key (Optional for Live Enrichment)
```bash
cp .env.example .env
# Edit .env and add your AbuseIPDB key:
# ABUSEIPDB_API_KEY=your_real_key
```
> `.env` is gitignored and `ABUSEIPDB_API_KEY` is never printed or logged.

### 3. Run the Pipeline
Run against all included sample logs in offline mock mode (including RFC1918 lab IP mock enrichment):
```bash
python -m src.cli --log-type all --offline --enrich-private-mock
```

Run against a specific log file with live AbuseIPDB enrichment:
```bash
python -m src.cli --log-type linux --input sample_logs/simulated_auth.log
python -m src.cli --log-type web --input sample_logs/simulated_access.log
python -m src.cli --log-type windows --input sample_logs/simulated_win_sec.csv
```

### 4. Inspect Generated Outputs
- `output/alerts.json` — Full structured alerts with evidence and threat intel metadata
- `output/alerts.csv` — Tabular alert feed (CSV-formula-injection safe)
- `output/tickets/ALT-*.md` — Automated Tier-1 Incident Tickets for High & Critical alerts

---

## Running Tests
```bash
pytest -v
```

---

## Project Structure
```text
sentinellite-soc/
├── .github/workflows/ci.yml
├── docs/
│   ├── Attack_Simulation_Lab.md
│   └── Tier1_Incident_Escalation_Report.md
├── sample_logs/
│   ├── simulated_access.log
│   ├── simulated_auth.log
│   └── simulated_win_sec.csv
├── src/
│   ├── cli.py
│   ├── models.py
│   ├── reporter.py
│   ├── engine/
│   │   ├── enricher.py
│   │   └── rules.py
│   └── parsers/
│       ├── linux_auth.py
│       ├── web_access.py
│       └── windows_events.py
├── tests/
│   └── test_pipeline.py
├── .env.example
├── .gitignore
├── LICENSE
├── pyproject.toml
├── README.md
└── requirements.txt
```

---

## Documentation
- [Attack Simulation Lab Guide](docs/Attack_Simulation_Lab.md)
- [Tier-1 SOC Incident Escalation Report](docs/Tier1_Incident_Escalation_Report.md)
