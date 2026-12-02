"""Detection engineering: each rule is a pure function Event list -> Alert list.

Every rule is mapped to MITRE ATT&CK and has tunable thresholds in CONFIG.
"""
from __future__ import annotations
import re
from collections import defaultdict
from typing import Dict, Iterable, List
from urllib.parse import unquote
from .models import Alert, Event

CONFIG = {
    "R001_threshold": 10, "R001_gap_s": 300,        # SSH brute force
    "R002_users": 5,      "R002_gap_s": 600,        # password spraying
    "R003_failures": 5,   "R003_lookback_s": 600,   # success after failures
    "R005_threshold": 30, "R005_gap_s": 120,        # web recon (4xx burst)
}

WEB_SIGNATURES = {
    "SQL injection": re.compile(r"(?i)(union\s+select|\bor\s+1=1|sleep\(\d+\)|information_schema|'\s*(or|and)\s)"),
    "Cross-site scripting": re.compile(r"(?i)(<script|onerror\s*=|javascript:)"),
    "Path traversal": re.compile(r"(?i)(\.\./|/etc/passwd|\\windows\\system32)"),
    "Command injection": re.compile(r"(?i)([;|]\s*(cat|wget|curl|nc|bash|sh)\b|\$\()"),
    "Log4Shell (CVE-2021-44228)": re.compile(r"(?i)\$\{jndi:"),
}
SCANNER_UA = re.compile(r"(?i)(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|nuclei)")
RISKY_SUDO = re.compile(r"(^|/)(ba|z|da)?sh$|\bsu\s+-|visudo|passwd|useradd|chmod\s+[0-7]*[4-7][0-7]{2}\s|/etc/shadow")


def _clusters(events: List[Event], gap_s: int) -> Iterable[List[Event]]:
    cur: List[Event] = []
    for e in sorted(events, key=lambda x: x.ts):
        if cur and (e.dt - cur[-1].dt).total_seconds() > gap_s:
            yield cur
            cur = []
        cur.append(e)
    if cur:
        yield cur


def _by(events: Iterable[Event], key) -> Dict:
    d = defaultdict(list)
    for e in events:
        d[key(e)].append(e)
    return d


def _alert(rule_id, title, sev, mitre, tactic, evs, desc, ip=None, user=None) -> Alert:
    evs = sorted(evs, key=lambda e: e.ts)
    return Alert(rule_id, title, sev, mitre, tactic, evs[0].ts, evs[-1].ts, ip, user,
                 evs[0].host, len(evs), desc, [e.id for e in evs if e.id is not None])


def r001_ssh_bruteforce(events: List[Event]) -> List[Alert]:
    out = []
    fails = [e for e in events if e.event_type == "ssh_failed"]
    for ip, evs in _by(fails, lambda e: e.src_ip).items():
        for c in _clusters(evs, CONFIG["R001_gap_s"]):
            if len(c) >= CONFIG["R001_threshold"]:
                users = sorted({e.user for e in c})
                out.append(_alert("R001", "SSH brute-force attack", "high", "T1110.001",
                                  "Credential Access", c,
                                  f"{len(c)} failed SSH logins from {ip} against {len(users)} account(s): "
                                  f"{', '.join(users[:5])}", ip=ip))
    return out


def r002_password_spraying(events: List[Event]) -> List[Alert]:
    out = []
    fails = [e for e in events if e.event_type == "ssh_failed"]
    for ip, evs in _by(fails, lambda e: e.src_ip).items():
        for c in _clusters(evs, CONFIG["R002_gap_s"]):
            users = {e.user for e in c}
            if len(users) >= CONFIG["R002_users"]:
                out.append(_alert("R002", "Password spraying / user enumeration", "high", "T1110.003",
                                  "Credential Access", c,
                                  f"{ip} tried {len(users)} distinct usernames ({len(c)} attempts).", ip=ip))
    return out


def r003_success_after_failures(events: List[Event]) -> List[Alert]:
    out = []
    fails = _by([e for e in events if e.event_type == "ssh_failed"], lambda e: e.src_ip)
    for ok in (e for e in events if e.event_type == "ssh_accepted"):
        prior = [f for f in fails.get(ok.src_ip, [])
                 if 0 <= (ok.dt - f.dt).total_seconds() <= CONFIG["R003_lookback_s"]]
        if len(prior) >= CONFIG["R003_failures"]:
            out.append(_alert("R003", "Successful login after repeated failures (possible compromise)",
                              "critical", "T1078", "Initial Access", prior + [ok],
                              f"{ok.src_ip} logged in as '{ok.user}' after {len(prior)} failures "
                              f"in {CONFIG['R003_lookback_s']//60} min.", ip=ok.src_ip, user=ok.user))
    return out


def r004_web_attacks(events: List[Event]) -> List[Alert]:
    hits = defaultdict(list)
    for e in events:
        if e.event_type != "http_request":
            continue
        target = unquote(unquote(e.extra.get("path", "")))
        for name, rx in WEB_SIGNATURES.items():
            if rx.search(target):
                hits[(e.src_ip, name)].append(e)
    out = []
    for (ip, name), evs in hits.items():
        ok = [e for e in evs if e.status.startswith("2")]
        sev = "critical" if ok and name in ("Command injection", "Log4Shell (CVE-2021-44228)") else "high"
        out.append(_alert("R004", f"Web attack: {name}", sev, "T1190", "Initial Access", evs,
                          f"{len(evs)} request(s) from {ip} matched {name} signatures "
                          f"({len(ok)} returned HTTP 2xx). Sample: {evs[0].extra['path'][:80]}", ip=ip))
    return out


def r005_web_recon(events: List[Event]) -> List[Alert]:
    out = []
    reqs = [e for e in events if e.event_type == "http_request"]
    for ip, evs in _by(reqs, lambda e: e.src_ip).items():
        bad = [e for e in evs if e.status.startswith("4")]
        for c in _clusters(bad, CONFIG["R005_gap_s"]):
            if len(c) >= CONFIG["R005_threshold"]:
                out.append(_alert("R005", "Web reconnaissance / content discovery", "medium", "T1595.003",
                                  "Reconnaissance", c, f"{len(c)} HTTP 4xx responses from {ip} "
                                  f"within a burst (directory brute forcing).", ip=ip))
        scan = [e for e in evs if SCANNER_UA.search(e.extra.get("ua", ""))]
        if scan:
            out.append(_alert("R005", "Known scanner user-agent", "medium", "T1595.002",
                              "Reconnaissance", scan,
                              f"{ip} used scanner UA '{scan[0].extra['ua'][:40]}'.", ip=ip))
    return out


def r006_privilege_escalation(events: List[Event]) -> List[Alert]:
    out = []
    for e in events:
        if e.event_type == "sudo_cmd" and e.extra.get("target") == "root" and RISKY_SUDO.search(e.extra["command"]):
            out.append(_alert("R006", "Suspicious sudo to root shell / account tooling", "high", "T1548.003",
                              "Privilege Escalation", [e],
                              f"'{e.user}' ran privileged command: {e.extra['command']}", user=e.user))
    return out


def r008_new_account(events: List[Event]) -> List[Alert]:
    return [_alert("R008", "New local account created", "medium", "T1136.001", "Persistence", [e],
                   f"Account '{e.user}' created on {e.host}; verify change ticket.", user=e.user)
            for e in events if e.event_type == "user_created"]


def r007_ioc_match(events: List[Event], iocs: Dict[str, dict]) -> List[Alert]:
    out = []
    for ip, evs in _by([e for e in events if e.src_ip in iocs], lambda e: e.src_ip).items():
        i = iocs[ip]
        out.append(_alert("R007", "Traffic from known-malicious IP (threat intel match)", "high", "T1071",
                          "Command and Control", evs,
                          f"{ip} listed in feed '{i['source']}' ({i['description']}, "
                          f"confidence {i['confidence']}).", ip=ip))
    return out


def run_all(events: List[Event], iocs: Dict[str, dict] | None = None) -> List[Alert]:
    alerts: List[Alert] = []
    for rule in (r001_ssh_bruteforce, r002_password_spraying, r003_success_after_failures,
                 r004_web_attacks, r005_web_recon, r006_privilege_escalation, r008_new_account):
        alerts += rule(events)
    if iocs:
        alerts += r007_ioc_match(events, iocs)
    return sorted(alerts, key=lambda a: (a.first_ts, a.rule_id))
