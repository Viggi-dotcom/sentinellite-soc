# Tier-1 SOC Incident Escalation Report

**Incident ID:** `INC-2026-1210-001`  
**Classification:** Multi-Stage Intrusion (Web Recon -> Web Exploitation -> SSH Brute Force -> Valid Account Compromise)  
**Severity:** **CRITICAL**  
**Escalation Target:** Tier-2 Incident Response (IR) Team  
**Analyst:** Tier-1 SOC Analyst (Automated via SentinelLite SOC)  

---

## 1. Executive Summary
Between `14:15:01Z` and `14:22:08Z` on `2026-12-10`, an external/lab threat actor operating from **`192.168.56.101`** executed a multi-stage attack against the Ubuntu web/SSH server (`ubuntu-web`). Activity progressed from automated directory enumeration (`gobuster/3.6`) to active web application exploitation attempts (SQL injection via `sqlmap/1.7.2`, reflected/stored XSS, and path traversal), followed by a high-velocity SSH brute-force attack that culminated in a **successful SSH password authentication** for the `ubuntu` account at `14:22:08Z`.

Simultaneously, a second external IP (**`198.51.100.77`**) performed a `UNION SELECT` SQL injection probe against the web tier (`Nikto/2.5.0`) and brute-forced the `Administrator` account on Windows Domain Controller `WIN-DC01.corp.local` (Event ID `4625` x11 -> Event ID `4624`).

Because both threat actors achieved successful authentications immediately following credential attacks, **immediate Tier-2 escalation and host containment are required**.

---

## 2. Reconstructed Attack Timeline (UTC)

| Timestamp (UTC) | Source IP | Target Host | Stage / Activity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| `2026-12-10T14:15:01Z` – `14:15:32Z` | `192.168.56.101` | `web-server` | 32 rapid HTTP `404` responses (`gobuster/3.6`) | `T1595.003` (Wordlist Scanning) |
| `2026-12-10T14:16:05Z` | `192.168.56.101` | `web-server` | URL-encoded SQLi (`admin' OR 1=1`) via `sqlmap/1.7.2` | `T1190` (Exploit Public-Facing App) |
| `2026-12-10T14:16:20Z` | `192.168.56.101` | `web-server` | URL-encoded XSS (`<script>alert(1)</script>`) | `T1190` (Exploit Public-Facing App) |
| `2026-12-10T14:16:35Z` | `192.168.56.101` | `web-server` | URL-encoded Path Traversal (`../../etc/passwd`) | `T1190` (Exploit Public-Facing App) |
| `2026-12-10T14:17:10Z` | `198.51.100.77` | `web-server` | `UNION SELECT` SQLi probe via `Nikto/2.5.0` | `T1190` / `T1595` |
| `2026-12-10T14:20:01Z` – `14:20:12Z` | `192.168.56.101` | `ubuntu-web` | 12 failed SSH logins (`admin`, `root`, `ubuntu`) in 11s | `T1110.001` (Password Guessing) |
| `2026-12-10T14:22:08Z` | `192.168.56.101` | `ubuntu-web` | **Successful SSH login (`Accepted password`) for `ubuntu`** | `T1078` (Valid Accounts) |
| `2026-12-10T14:23:05Z` – `14:25:35Z` | `185.220.101.42` | `ubuntu-web` | SSH Password Spray across 6 distinct accounts | `T1110.003` (Password Spraying) |
| `2026-12-10T14:25:01Z` – `14:25:11Z` | `198.51.100.77` | `WIN-DC01.corp.local` | 11 Windows Event ID `4625` failures (`Administrator`) | `T1110.001` (Password Guessing) |
| `2026-12-10T14:26:40Z` | `198.51.100.77` | `WIN-DC01.corp.local` | **Successful Windows logon (`4624`) for `Administrator`** | `T1078` (Valid Accounts) |

---

## 3. Indicators of Compromise (IOCs)

| Indicator Type | Value | Context / Role |
| :--- | :--- | :--- |
| **IPv4** | `192.168.56.101` | Lab attacker executing web recon, SQLi/XSS/LFI, SSH brute force, and successful SSH login |
| **IPv4** | `198.51.100.77` | External attacker executing Nikto SQLi probe and Windows `Administrator` RDP/Logon brute force + compromise |
| **IPv4** | `185.220.101.42` | External SSH password spraying source (`alice`, `bob`, `charlie`, `devops`, `postgres`, `jenkins`) |
| **Compromised Account (Linux)** | `ubuntu` on `ubuntu-web` | `Accepted password` from `192.168.56.101` 116s after brute-force burst |
| **Compromised Account (Windows)** | `Administrator` on `WIN-DC01.corp.local` | Event ID `4624` LogonType 10 from `198.51.100.77` 89s after 11x `4625` failures |
| **User-Agents** | `gobuster/3.6`, `sqlmap/1.7.2`, `Nikto/2.5.0` | Automated scanning and exploitation signatures |

---

## 4. Severity Justification
- **Critical (`T1078`):** A successful authentication immediately following an automated brute-force burst indicates weak/compromised credentials and active unauthorized interactive access.
- **High (`T1190`, `T1110.001`, `T1110.003`):** Multiple exploitation payloads returned HTTP `200` (`login`, `profile`), requiring application-level verification of SQLi/XSS impact.

---

## 5. Escalation Criteria & Recommended Actions
### Tier-1 Containment Already Recommended
1. Block `192.168.56.101`, `198.51.100.77`, and `185.220.101.42` at perimeter firewall / host-based firewall.
2. Disable password-based SSH authentication on `ubuntu-web` and rotate `ubuntu` credentials.
3. Force password reset and terminate active RDP sessions for `Administrator` on `WIN-DC01.corp.local`.

### Tier-2 Handoff Checklist
- [ ] Perform volatile memory / shell history / `~/.ssh/authorized_keys` triage on `ubuntu-web`.
- [ ] Audit Windows Security Events (`4688`, `4698`, `4720`, `7045`) on `WIN-DC01.corp.local` after `14:26:40Z` for persistence or privilege abuse.
- [ ] Inspect web application backend logs for HTTP `200` responses to `sqlmap` and XSS payloads.
