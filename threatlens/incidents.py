"""Alert correlation: group alerts into incidents by actor (src_ip, else host/user) and time."""
from __future__ import annotations
from collections import defaultdict
from datetime import datetime
from typing import List
from .models import Alert, SEVERITY_WEIGHT

KILL_CHAIN = ["Reconnaissance", "Initial Access", "Credential Access", "Command and Control",
              "Privilege Escalation", "Persistence"]
LINK_WINDOW_S = 3600


def _sev(score: int, tactics: int) -> str:
    if score >= 15 or tactics >= 4:
        return "critical"
    if score >= 8:
        return "high"
    return "medium" if score >= 3 else "low"


def correlate(alerts: List[Alert], store) -> List[int]:
    """Link by IP; IP-less alerts (sudo/useradd) join an incident on the same host within the window."""
    groups: List[dict] = []
    ip_alerts = [a for a in alerts if a.src_ip]
    by_ip = defaultdict(list)
    for a in ip_alerts:
        by_ip[a.src_ip].append(a)
    for ip, al in by_ip.items():
        al.sort(key=lambda a: a.first_ts)
        cur = None
        for a in al:
            if cur and (datetime.fromisoformat(a.first_ts) - datetime.fromisoformat(cur["last"])).total_seconds() <= LINK_WINDOW_S:
                cur["alerts"].append(a); cur["last"] = max(cur["last"], a.last_ts)
            else:
                cur = {"ip": ip, "alerts": [a], "first": a.first_ts, "last": a.last_ts, "host": a.host}
                groups.append(cur)
    for a in (x for x in alerts if not x.src_ip):
        t = datetime.fromisoformat(a.first_ts)
        for g in groups:
            lo = datetime.fromisoformat(g["first"])
            hi = datetime.fromisoformat(g["last"])
            if g["host"] == a.host and 0 <= (t - lo).total_seconds() and (t - hi).total_seconds() <= LINK_WINDOW_S \
                    and any(x.rule_id == "R003" for x in g["alerts"]):
                g["alerts"].append(a); g["last"] = max(g["last"], a.last_ts)
                break
        else:
            groups.append({"ip": None, "alerts": [a], "first": a.first_ts, "last": a.last_ts, "host": a.host})
    ids = []
    for g in groups:
        al = g["alerts"]
        score = sum(SEVERITY_WEIGHT[a.severity] for a in al)
        tactics = sorted({a.tactic for a in al}, key=lambda t: KILL_CHAIN.index(t) if t in KILL_CHAIN else 99)
        sev = _sev(score, len(tactics))
        who = g["ip"] or f"host {g['host']}"
        title = f"{'Multi-stage intrusion' if len(tactics) > 2 else 'Suspicious activity'} from {who}"
        ids.append(store.save_incident(title, sev, score, g["ip"], g["first"], g["last"], tactics,
                                       [a.id for a in al]))
    return ids
