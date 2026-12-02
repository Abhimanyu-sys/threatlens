"""Normalized data model shared by parsers, detections and storage."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Event:
    ts: str                      # ISO-8601, UTC, naive
    source: str                  # auth | web
    host: str
    event_type: str              # ssh_failed | ssh_accepted | sudo_cmd | user_created | http_request
    user: Optional[str] = None
    src_ip: Optional[str] = None
    status: Optional[str] = None
    raw: str = ""
    extra: dict = field(default_factory=dict)
    id: Optional[int] = None

    @property
    def dt(self) -> datetime:
        return datetime.fromisoformat(self.ts)


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str                # low | medium | high | critical
    mitre_id: str
    tactic: str
    first_ts: str
    last_ts: str
    src_ip: Optional[str]
    user: Optional[str]
    host: Optional[str]
    count: int
    description: str
    event_ids: list = field(default_factory=list)
    id: Optional[int] = None


SEVERITY_WEIGHT = {"low": 1, "medium": 3, "high": 5, "critical": 8}
