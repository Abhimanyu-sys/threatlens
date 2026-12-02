# ThreatLens

[![CI](https://github.com/YOUR_USER/threatlens/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)

A dependency-free **mini-SIEM and incident-response toolkit** that ingests Linux auth logs and web-server
access logs, detects attacks with MITRE ATT&CK-mapped rules, correlates alerts into incidents, and produces
analyst-ready reports. It also includes **file-integrity monitoring** (forensics) and an **SSH configuration
vulnerability audit**.

## The real-world problem
SOC analysts drown in raw log noise. A brute-force burst, a lucky login, a `sudo bash` and a new backdoor user
are four log lines in four places, yet together they are one **compromise**. ThreatLens shows how to turn
low-level events into a single prioritised incident with a timeline and a response plan.

## Features
| Area | What it does | Internship area covered |
|---|---|---|
| Log analysis | Parsers for sshd/sudo/useradd (syslog) and Apache/Nginx combined logs -> normalized schema | System log analysis |
| Detection | 8 rules: brute force, spraying, success-after-failures, SQLi/XSS/traversal/CMDi/Log4Shell, recon, priv-esc, new account, threat-intel IOC | SOC / SIEM, threat identification |
| Correlation | Groups alerts per attacker into incidents; kill-chain ordering and severity scoring | Incident response |
| Forensics | SHA-256 file-integrity baseline & diff (added/modified/deleted/permission change) | Digital forensics |
| Vulnerability assessment | CIS-inspired `sshd_config` audit with 0-100 score and remediation text | Vulnerability assessments |
| Reporting | Markdown incident report with timeline and per-rule remediation | Documentation & reporting |
| Quality | 12 unit and end-to-end tests, GitHub Actions CI, idempotent ingestion | Testing / automation |

## Quick start (Python 3.9+, no pip installs)
```bash
python -m threatlens demo            # generates logs, ingests, detects, reports, audits
cat demo_output/incident_report.md
make test
```

Use it on your own logs:
```bash
python -m threatlens ingest /var/log/auth.log --type auth --year 2026
python -m threatlens ingest /var/log/nginx/access.log --type web
python -m threatlens detect
python -m threatlens report --out report.md
python -m threatlens fim-baseline /etc --out baseline.json   # later: fim-check /etc
python -m threatlens audit-ssh /etc/ssh/sshd_config
```

## Demo result
The synthetic dataset (751 events, seeded) hides three attackers. ThreatLens raises 15 alerts and groups them into
3 incidents. Incident #1 (`203.0.113.50`) is a **CRITICAL 4-stage intrusion**: brute force, valid-account login,
root shell via sudo, backdoor user `support`, plus a threat-intel match.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DETECTIONS.md](docs/DETECTIONS.md),
[docs/SCHEMA.md](docs/SCHEMA.md) and [docs/INTERVIEW_NOTES.md](docs/INTERVIEW_NOTES.md).

## Limitations (honest engineering)
Thresholds are static, not baselined per environment. Signature rules are not a WAF. Time is assumed to be UTC for
auth logs. Production use would add streaming ingestion, Sigma rule support and a case-management backend.
These are listed in the roadmap.

## Roadmap
Sigma rule import - Windows Event Log (4625/4624/4688) parser - GeoIP/ASN enrichment - Elastic/Splunk export - ML baselining.

## Ethics
All IPs are RFC 5737 documentation addresses. Only analyse systems/logs you are authorised to examine.
