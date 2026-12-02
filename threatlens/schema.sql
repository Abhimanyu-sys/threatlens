-- ThreatLens relational schema (SQLite)
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,              -- ISO-8601 UTC
    source     TEXT NOT NULL,
    host       TEXT NOT NULL,
    event_type TEXT NOT NULL,
    user       TEXT,
    src_ip     TEXT,
    status     TEXT,
    raw        TEXT NOT NULL,
    extra      TEXT NOT NULL DEFAULT '{}', -- JSON
    UNIQUE (ts, host, event_type, raw)     -- idempotent re-ingest
);
CREATE INDEX IF NOT EXISTS idx_events_type_ts ON events (event_type, ts);
CREATE INDEX IF NOT EXISTS idx_events_ip      ON events (src_ip);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id     TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    mitre_id    TEXT NOT NULL,
    tactic      TEXT NOT NULL,
    first_ts    TEXT NOT NULL,
    last_ts     TEXT NOT NULL,
    src_ip      TEXT,
    user        TEXT,
    host        TEXT,
    count       INTEGER NOT NULL,
    description TEXT NOT NULL,
    event_ids   TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts (src_ip);

CREATE TABLE IF NOT EXISTS incidents (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    title     TEXT NOT NULL,
    severity  TEXT NOT NULL,
    score     INTEGER NOT NULL,
    src_ip    TEXT,
    first_ts  TEXT NOT NULL,
    last_ts   TEXT NOT NULL,
    tactics   TEXT NOT NULL,               -- JSON, kill-chain ordered
    status    TEXT NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    alert_id    INTEGER NOT NULL REFERENCES alerts(id)    ON DELETE CASCADE,
    PRIMARY KEY (incident_id, alert_id)
);
