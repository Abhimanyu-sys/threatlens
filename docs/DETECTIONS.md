# Detection catalogue
| ID | Detection | ATT&CK | Logic | Severity | Known false positives / tuning |
|---|---|---|---|---|---|
| R001 | SSH brute force | T1110.001 | >=10 failures from one IP, gaps <=5 min | High | NAT'd offices; allow-list scanners |
| R002 | Password spraying | T1110.003 | >=5 distinct users from one IP, gaps <=10 min | High | Shared jump hosts |
| R003 | Success after failures | T1078 | Accepted login with >=5 failures from same IP in prior 10 min | Critical | Users with forgotten passwords (low IP count) |
| R004 | Web attack signatures | T1190 | Regex on double-URL-decoded path; critical if CMDi/Log4Shell got HTTP 2xx | High/Critical | Security scanners authorised by you |
| R005 | Web recon | T1595.002/.003 | >=30 4xx in burst, or scanner UA | Medium | Broken-link crawlers |
| R006 | Suspicious sudo | T1548.003 | sudo to root running shell/passwd/visudo/useradd | High | Admins - correlate with change tickets |
| R007 | Threat-intel IOC | T1071 | src IP in IOC feed | High | Stale indicators |
| R008 | New local account | T1136.001 | `useradd` log line | Medium | Legit provisioning |
