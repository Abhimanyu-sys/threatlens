"""Incident report generator (Markdown) - what a SOC analyst hands to the IR lead."""
from __future__ import annotations
from .db import Store

RECS = {
    "R001": "Block the source IP at the firewall/WAF; enforce fail2ban or rate limiting on sshd.",
    "R002": "Enforce MFA and key-only SSH; review accounts that were targeted.",
    "R003": "TREAT AS COMPROMISE: disable the account, kill sessions, rotate credentials, start forensic triage.",
    "R004": "Patch the vulnerable endpoint, add WAF rules, review application logs for data access.",
    "R005": "Rate-limit and block the source; confirm no sensitive paths were exposed.",
    "R006": "Review the sudo session, collect shell history, check for new SUID files / cron jobs.",
    "R007": "Block IOC at perimeter and hunt for the same indicator across all log sources.",
    "R008": "Validate against change management; disable the account if unauthorised and audit its activity.",
}


def build_markdown(store: Store) -> str:
    incidents, alerts = store.fetch_incidents(), {a.id: a for a in store.fetch_alerts()}
    L = ["# ThreatLens - Security Incident Report", "",
         f"- Events analysed: **{store.count_events()}**",
         f"- Alerts raised: **{len(alerts)}**",
         f"- Incidents: **{len(incidents)}**", ""]
    for inc in incidents:
        L += [f"## Incident #{inc['id']} - {inc['title']}", "",
              f"| Severity | Score | Window (UTC) | Source IP |", "|---|---|---|---|",
              f"| **{inc['severity'].upper()}** | {inc['score']} | {inc['first_ts']} -> {inc['last_ts']} | {inc['src_ip'] or 'n/a'} |",
              "", f"**Kill-chain stages observed:** {' -> '.join(inc['tactics'])}", "",
              "### Timeline", "", "| Time | Rule | ATT&CK | Detail |", "|---|---|---|---|"]
        al = sorted((alerts[i] for i in inc["alert_ids"]), key=lambda a: a.first_ts)
        for a in al:
            L.append(f"| {a.first_ts} | {a.rule_id} ({a.severity}) | {a.mitre_id} | {a.description} |")
        L += ["", "### Recommended response", ""]
        for r in sorted({a.rule_id for a in al}):
            L.append(f"- **{r}**: {RECS[r]}")
        L.append("")
    return "\n".join(L)
