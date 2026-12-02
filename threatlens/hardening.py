"""Configuration vulnerability assessment: sshd_config benchmark (CIS-inspired)."""
from __future__ import annotations
from typing import Dict, List

# key, predicate(value)->bool, default when unset, severity, recommendation, reference
CHECKS = [
    ("permitrootlogin", lambda v: v in ("no", "prohibit-password", "without-password"), "prohibit-password",
     "high", "Set 'PermitRootLogin no'.", "CIS 5.2.10"),
    ("passwordauthentication", lambda v: v == "no", "yes", "high",
     "Use key-based auth: 'PasswordAuthentication no'.", "CIS 5.2.12"),
    ("permitemptypasswords", lambda v: v == "no", "no", "critical",
     "Set 'PermitEmptyPasswords no'.", "CIS 5.2.11"),
    ("maxauthtries", lambda v: v.isdigit() and int(v) <= 4, "6", "medium",
     "Set 'MaxAuthTries 4' or lower.", "CIS 5.2.7"),
    ("x11forwarding", lambda v: v == "no", "no", "low", "Disable X11 forwarding.", "CIS 5.2.6"),
    ("loglevel", lambda v: v in ("info", "verbose"), "info", "low",
     "Use 'LogLevel VERBOSE' so key fingerprints are logged.", "CIS 5.2.5"),
    ("clientaliveinterval", lambda v: v.isdigit() and 0 < int(v) <= 300, "0", "low",
     "Set 'ClientAliveInterval 300' to drop idle sessions.", "CIS 5.2.16"),
    ("protocol", lambda v: v == "2", "2", "critical", "Only SSH protocol 2 is acceptable.", "CIS 5.2.4"),
]


def parse_sshd(text: str) -> Dict[str, str]:
    cfg: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            parts = line.split(None, 1)
            if len(parts) == 2:
                cfg.setdefault(parts[0].lower(), parts[1].strip().lower())  # first match wins in sshd
    return cfg


def audit_sshd(text: str) -> List[dict]:
    cfg = parse_sshd(text)
    results = []
    for key, ok, default, sev, rec, ref in CHECKS:
        val = cfg.get(key, default)
        results.append({"check": key, "value": val, "explicit": key in cfg, "passed": ok(val),
                        "severity": sev, "recommendation": rec, "reference": ref})
    return results


def score(results: List[dict]) -> int:
    w = {"low": 1, "medium": 2, "high": 4, "critical": 6}
    total = sum(w[r["severity"]] for r in results)
    lost = sum(w[r["severity"]] for r in results if not r["passed"])
    return round(100 * (total - lost) / total)
