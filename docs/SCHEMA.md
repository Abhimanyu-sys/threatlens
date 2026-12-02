# Database schema (`threatlens/schema.sql`)
```
events (id PK, ts, source, host, event_type, user, src_ip, status, raw, extra JSON)  UNIQUE(ts,host,event_type,raw)
alerts (id PK, rule_id, title, severity CHECK, mitre_id, tactic, first_ts, last_ts, src_ip, user, host, count, description, event_ids JSON)
incidents (id PK, title, severity, score, src_ip, first_ts, last_ts, tactics JSON, status)
incident_alerts (incident_id FK->incidents, alert_id FK->alerts)  PK(incident_id, alert_id)  -- M:N
```
Indexes: `(event_type, ts)` for rule scans, `src_ip` for pivoting. `ON DELETE CASCADE` keeps re-detection clean.
Useful hunting query:
```sql
SELECT src_ip, COUNT(*) c FROM events WHERE event_type='ssh_failed' GROUP BY src_ip ORDER BY c DESC LIMIT 10;
```
