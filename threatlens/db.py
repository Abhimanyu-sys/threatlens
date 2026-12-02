"""SQLite persistence layer."""
from __future__ import annotations
import json, sqlite3
from pathlib import Path
from typing import Iterable, List, Optional
from .models import Event, Alert

SCHEMA = Path(__file__).with_name("schema.sql")


class Store:
    def __init__(self, path: str = "threatlens.db"):
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA.read_text())

    def close(self):
        self.conn.close()

    # ---- events -----------------------------------------------------
    def insert_events(self, events: Iterable[Event]) -> int:
        cur = self.conn.cursor()
        before = self.conn.total_changes
        cur.executemany(
            "INSERT OR IGNORE INTO events (ts,source,host,event_type,user,src_ip,status,raw,extra)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            [(e.ts, e.source, e.host, e.event_type, e.user, e.src_ip, e.status,
              e.raw, json.dumps(e.extra)) for e in events])
        self.conn.commit()
        return self.conn.total_changes - before

    def fetch_events(self, event_type: Optional[str] = None) -> List[Event]:
        q, args = "SELECT * FROM events", ()
        if event_type:
            q, args = q + " WHERE event_type=?", (event_type,)
        rows = self.conn.execute(q + " ORDER BY ts, id", args).fetchall()
        return [Event(r["ts"], r["source"], r["host"], r["event_type"], r["user"],
                      r["src_ip"], r["status"], r["raw"], json.loads(r["extra"]), r["id"])
                for r in rows]

    def count_events(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    # ---- alerts / incidents ----------------------------------------
    def reset_detections(self):
        self.conn.execute("DELETE FROM incident_alerts")
        self.conn.execute("DELETE FROM incidents")
        self.conn.execute("DELETE FROM alerts")
        self.conn.commit()

    def save_alerts(self, alerts: Iterable[Alert]) -> List[Alert]:
        out = []
        for a in alerts:
            cur = self.conn.execute(
                "INSERT INTO alerts (rule_id,title,severity,mitre_id,tactic,first_ts,last_ts,"
                "src_ip,user,host,count,description,event_ids) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (a.rule_id, a.title, a.severity, a.mitre_id, a.tactic, a.first_ts, a.last_ts,
                 a.src_ip, a.user, a.host, a.count, a.description, json.dumps(a.event_ids)))
            a.id = cur.lastrowid
            out.append(a)
        self.conn.commit()
        return out

    def fetch_alerts(self) -> List[Alert]:
        rows = self.conn.execute("SELECT * FROM alerts ORDER BY first_ts, id").fetchall()
        return [Alert(r["rule_id"], r["title"], r["severity"], r["mitre_id"], r["tactic"],
                      r["first_ts"], r["last_ts"], r["src_ip"], r["user"], r["host"],
                      r["count"], r["description"], json.loads(r["event_ids"]), r["id"])
                for r in rows]

    def save_incident(self, title, severity, score, src_ip, first_ts, last_ts, tactics, alert_ids):
        cur = self.conn.execute(
            "INSERT INTO incidents (title,severity,score,src_ip,first_ts,last_ts,tactics)"
            " VALUES (?,?,?,?,?,?,?)",
            (title, severity, score, src_ip, first_ts, last_ts, json.dumps(tactics)))
        iid = cur.lastrowid
        self.conn.executemany("INSERT INTO incident_alerts VALUES (?,?)",
                              [(iid, a) for a in alert_ids])
        self.conn.commit()
        return iid

    def fetch_incidents(self):
        rows = self.conn.execute("SELECT * FROM incidents ORDER BY score DESC, id").fetchall()
        res = []
        for r in rows:
            d = dict(r)
            d["tactics"] = json.loads(d["tactics"])
            d["alert_ids"] = [x[0] for x in self.conn.execute(
                "SELECT alert_id FROM incident_alerts WHERE incident_id=?", (r["id"],))]
            res.append(d)
        return res

    def get_events_by_ids(self, ids):
        if not ids:
            return []
        q = ",".join("?" * len(ids))
        rows = self.conn.execute(f"SELECT * FROM events WHERE id IN ({q}) ORDER BY ts", ids).fetchall()
        return [Event(r["ts"], r["source"], r["host"], r["event_type"], r["user"], r["src_ip"],
                      r["status"], r["raw"], json.loads(r["extra"]), r["id"]) for r in rows]
