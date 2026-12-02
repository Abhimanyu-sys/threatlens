# Architecture

```
 auth.log ─┐                                   ┌─> alerts ─> correlate ─> incidents ─> report.md
           ├─> parsers ─> Event ─> SQLite ─> rules (R001-R008) ─┘
 access.log┘              (normalized)          ▲
                                                └─ IOC feed (CSV)

 /etc tree ─> FIM snapshot ─> baseline.json ─> diff        sshd_config ─> hardening audit ─> score
```
Design decisions
- **Normalize first**: rules never see raw text, so adding a log source means adding only a parser.
- **Pure-function rules**: `events -> alerts`, trivially unit-testable; thresholds live in `rules.CONFIG`.
- **Gap-based clustering** instead of fixed windows prevents one attack from generating dozens of duplicate alerts.
- **Idempotent ingest** via a UNIQUE constraint, so re-running on a rotating log is safe.
- **Correlation key = attacker IP**, with IP-less host events (sudo, useradd) joined to a compromised-host incident.
- **Stdlib only**: runs on a locked-down analyst box with no installs.
