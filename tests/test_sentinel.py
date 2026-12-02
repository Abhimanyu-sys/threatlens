import json, tempfile, unittest
from pathlib import Path
from threatlens import fim, hardening, parsers, rules, incidents
from threatlens.db import Store
from tools.gen_logs import generate

AUTH_FAIL = "Nov 29 11:00:01 web01 sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2"
WEB = '198.51.100.1 - - [29/Nov/2026:11:00:01 +0000] "GET /a?id=1%20UNION%20SELECT%201 HTTP/1.1" 200 12 "-" "curl/8"'


class ParserTests(unittest.TestCase):
    def test_ssh_failed(self):
        e = parsers.parse_auth_line(AUTH_FAIL, 2026)
        self.assertEqual((e.event_type, e.user, e.src_ip), ("ssh_failed", "admin", "203.0.113.9"))
        self.assertTrue(e.extra["invalid_user"])

    def test_web(self):
        e = parsers.parse_web_line(WEB)
        self.assertEqual((e.src_ip, e.status), ("198.51.100.1", "200"))

    def test_garbage_ignored(self):
        self.assertIsNone(parsers.parse_auth_line("not a log line", 2026))
        self.assertIsNone(parsers.parse_web_line("???"))


class RuleTests(unittest.TestCase):
    def _fails(self, n, users=("root",)):
        return [parsers.parse_auth_line(
            f"Nov 29 11:00:{i:02d} web01 sshd[1]: Failed password for {users[i % len(users)]} from 1.2.3.4 port {i} ssh2", 2026)
            for i in range(n)]

    def test_bruteforce_threshold(self):
        self.assertEqual(len(rules.r001_ssh_bruteforce(self._fails(10))), 1)
        self.assertEqual(len(rules.r001_ssh_bruteforce(self._fails(9))), 0)

    def test_spraying(self):
        self.assertEqual(len(rules.r002_password_spraying(self._fails(10, ("a", "b", "c", "d", "e")))), 1)

    def test_success_after_failures_is_critical(self):
        ok = parsers.parse_auth_line("Nov 29 11:01:00 web01 sshd[1]: Accepted password for root from 1.2.3.4 port 9 ssh2", 2026)
        al = rules.r003_success_after_failures(self._fails(6) + [ok])
        self.assertEqual(al[0].severity, "critical")

    def test_web_signature_with_double_encoding(self):
        e = parsers.parse_web_line(WEB.replace("UNION%20SELECT", "UNION%2520SELECT"))
        self.assertEqual(rules.r004_web_attacks([e])[0].title, "Web attack: SQL injection")

    def test_no_false_positive_on_benign_web(self):
        e = parsers.parse_web_line('10.0.0.1 - - [29/Nov/2026:11:00:01 +0000] "GET /products HTTP/1.1" 200 5 "-" "Mozilla/5.0"')
        self.assertEqual(rules.r004_web_attacks([e]), [])


class EndToEnd(unittest.TestCase):
    def test_pipeline_finds_multistage_intrusion(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d); generate(d)
            s = Store(str(d / "t.db"))
            s.insert_events(parsers.parse_file(str(d / "auth.log"), "auth", 2026))
            s.insert_events(parsers.parse_file(str(d / "access.log"), "web", 2026))
            n = s.count_events()
            self.assertEqual(s.insert_events(parsers.parse_file(str(d / "auth.log"), "auth", 2026)), 0)  # idempotent
            self.assertEqual(s.count_events(), n)
            alerts = s.save_alerts(rules.run_all(s.fetch_events(), {"203.0.113.50": {"source": "t", "confidence": "9", "description": "x"}}))
            incidents.correlate(alerts, s)
            top = [i for i in s.fetch_incidents() if i["src_ip"] == "203.0.113.50"][0]
            self.assertEqual(top["severity"], "critical")
            self.assertIn("Privilege Escalation", top["tactics"])
            self.assertIn("Persistence", top["tactics"])


class FimAndHardening(unittest.TestCase):
    def test_fim_detects_changes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "etc"; root.mkdir()
            (root / "a.conf").write_text("x"); (root / "b.conf").write_text("y")
            fim.save_baseline(str(root), str(Path(d) / "b.json"))
            (root / "a.conf").write_text("tampered"); (root / "b.conf").unlink(); (root / "evil.sh").write_text("#!")
            r = fim.compare(str(root), str(Path(d) / "b.json"))
            self.assertEqual((r["modified"], r["deleted"], r["added"]), (["a.conf"], ["b.conf"], ["evil.sh"]))

    def test_hardening_score(self):
        good = "PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\nLogLevel VERBOSE\nClientAliveInterval 300\n"
        self.assertEqual(hardening.score(hardening.audit_sshd(good)), 100)
        self.assertLess(hardening.score(hardening.audit_sshd("PermitRootLogin yes")), 70)

    def test_first_match_wins(self):
        self.assertEqual(hardening.parse_sshd("PermitRootLogin no\nPermitRootLogin yes")["permitrootlogin"], "no")


if __name__ == "__main__":
    unittest.main()
