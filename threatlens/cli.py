"""Command line interface:  python -m threatlens <command>"""
from __future__ import annotations
import argparse, json, os, sys
from datetime import datetime
from pathlib import Path
from . import fim, hardening, incidents, parsers, report, rules, intel
from .db import Store

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_IOC = str(ROOT / "data" / "ioc_feed.csv")


def cmd_ingest(a):
    s = Store(a.db)
    evs = list(parsers.parse_file(a.file, a.type, a.year))
    print(f"parsed {len(evs)} events, inserted {s.insert_events(evs)} new")


def cmd_detect(a):
    s = Store(a.db)
    s.reset_detections()
    iocs = intel.load_iocs(a.ioc) if os.path.exists(a.ioc) else {}
    alerts = s.save_alerts(rules.run_all(s.fetch_events(), iocs))
    ids = incidents.correlate(alerts, s)
    print(f"{len(alerts)} alerts -> {len(ids)} incidents")
    for i in s.fetch_incidents():
        print(f"  #{i['id']} [{i['severity'].upper():8}] score={i['score']:>2} {i['title']}")


def cmd_report(a):
    md = report.build_markdown(Store(a.db))
    Path(a.out).write_text(md)
    print(f"report written to {a.out}")


def cmd_fim_baseline(a):
    print(f"baseline of {fim.save_baseline(a.path, a.out)} files saved to {a.out}")


def cmd_fim_check(a):
    d = fim.compare(a.path, a.baseline)
    print(json.dumps(d, indent=2))
    return 1 if any(d.values()) else 0


def cmd_audit(a):
    res = hardening.audit_sshd(Path(a.file).read_text())
    for r in res:
        print(f"[{'PASS' if r['passed'] else 'FAIL'}] {r['check']:<24} = {r['value']:<18} "
              f"{'' if r['passed'] else r['severity'].upper() + ': ' + r['recommendation'] + ' (' + r['reference'] + ')'}")
    print(f"\nHardening score: {hardening.score(res)}/100")


def cmd_demo(a):
    sys.path.insert(0, str(ROOT))
    from tools.gen_logs import generate
    out = Path(a.out_dir); out.mkdir(parents=True, exist_ok=True)
    generate(out)
    db = out / "demo.db"
    if db.exists():
        db.unlink()
    ns = argparse.Namespace(db=str(db), year=2026, ioc=DEFAULT_IOC)
    for f, t in (("auth.log", "auth"), ("access.log", "web")):
        cmd_ingest(argparse.Namespace(db=str(db), file=str(out / f), type=t, year=2026))
    cmd_detect(ns)
    cmd_report(argparse.Namespace(db=str(db), out=str(out / "incident_report.md")))
    cmd_audit(argparse.Namespace(file=str(ROOT / "data" / "sshd_config.insecure")))


def main(argv=None):
    p = argparse.ArgumentParser(prog="threatlens", description=__doc__)
    sp = p.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("ingest"); s.add_argument("file"); s.add_argument("--type", choices=["auth", "web"], required=True)
    s.add_argument("--db", default="threatlens.db"); s.add_argument("--year", type=int, default=datetime.utcnow().year); s.set_defaults(f=cmd_ingest)
    s = sp.add_parser("detect"); s.add_argument("--db", default="threatlens.db"); s.add_argument("--ioc", default=DEFAULT_IOC); s.set_defaults(f=cmd_detect)
    s = sp.add_parser("report"); s.add_argument("--db", default="threatlens.db"); s.add_argument("--out", default="incident_report.md"); s.set_defaults(f=cmd_report)
    s = sp.add_parser("fim-baseline"); s.add_argument("path"); s.add_argument("--out", default="baseline.json"); s.set_defaults(f=cmd_fim_baseline)
    s = sp.add_parser("fim-check"); s.add_argument("path"); s.add_argument("--baseline", default="baseline.json"); s.set_defaults(f=cmd_fim_check)
    s = sp.add_parser("audit-ssh"); s.add_argument("file"); s.set_defaults(f=cmd_audit)
    s = sp.add_parser("demo"); s.add_argument("--out-dir", default="demo_output"); s.set_defaults(f=cmd_demo)
    a = p.parse_args(argv)
    return a.f(a) or 0
