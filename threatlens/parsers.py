"""Log parsers: raw text -> normalized Event objects."""
from __future__ import annotations
import re
from datetime import datetime, timezone
from typing import Iterable, Iterator, Optional
from .models import Event

SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/.]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
SSH_FAIL = re.compile(
    r"Failed (?:password|publickey) for (?P<inv>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)")
SSH_OK = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)")
SUDO = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*TTY=\S+\s*;\s*PWD=\S+\s*;\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$")
USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+)")
COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')


def parse_auth_line(line: str, year: int) -> Optional[Event]:
    m = SYSLOG.match(line.rstrip("\n"))
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    base = dict(ts=ts.isoformat(), source="auth", host=m["host"], raw=line.rstrip("\n"))
    proc, msg = m["proc"], m["msg"]
    if proc == "sshd":
        if (f := SSH_FAIL.search(msg)):
            return Event(event_type="ssh_failed", user=f["user"], src_ip=f["ip"], status="failure",
                         extra={"invalid_user": bool(f["inv"]), "port": int(f["port"])}, **base)
        if (o := SSH_OK.search(msg)):
            return Event(event_type="ssh_accepted", user=o["user"], src_ip=o["ip"], status="success",
                         extra={"method": o["method"], "port": int(o["port"])}, **base)
    elif proc == "sudo" and (s := SUDO.match(msg)):
        return Event(event_type="sudo_cmd", user=s["user"], status="success",
                     extra={"target": s["target"], "command": s["cmd"].strip()}, **base)
    elif proc == "useradd" and (u := USERADD.search(msg)):
        return Event(event_type="user_created", user=u["user"], status="success", **base)
    return None


def parse_web_line(line: str, host: str = "web") -> Optional[Event]:
    m = COMBINED.match(line.rstrip("\n"))
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).replace(tzinfo=None)
    return Event(ts=ts.isoformat(), source="web", host=host, event_type="http_request",
                 user=None if m["user"] == "-" else m["user"], src_ip=m["ip"], status=m["status"],
                 raw=line.rstrip("\n"),
                 extra={"method": m["method"], "path": m["path"], "ua": m["ua"] or "",
                        "size": m["size"]})


def parse_file(path: str, kind: str, year: int = datetime.utcnow().year) -> Iterator[Event]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            ev = parse_auth_line(line, year) if kind == "auth" else parse_web_line(line)
            if ev:
                yield ev
