# Be able to explain these (interview prep)
1. Why gap-clustering instead of a sliding window? What are the trade-offs?
2. Walk through how R003 reduces false positives compared with R001 alone.
3. Why is double URL-decoding needed? (evasion via `%252e`). What evasions are still missed?
4. How would you tune thresholds in a real SOC? (baseline per asset, allow-lists, feedback loop on closed alerts)
5. Map each alert to the ATT&CK matrix; which tactics are you blind to? (lateral movement, exfiltration)
6. How would you scale this? (streaming ingestion, partitioned tables, Sigma, Elastic)
7. Forensics: why hash files with SHA-256 and what does an attacker do to defeat FIM? (tamper the baseline - store it off-host)
