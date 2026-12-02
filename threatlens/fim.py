"""File Integrity Monitoring - baseline & diff (forensic triage of tampering)."""
from __future__ import annotations
import hashlib, json, os, stat
from pathlib import Path


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot(root: str) -> dict:
    snap = {}
    for dp, _, files in os.walk(root):
        for f in sorted(files):
            p = Path(dp) / f
            try:
                st = p.lstat()
                if not stat.S_ISREG(st.st_mode):
                    continue
                snap[str(p.relative_to(root))] = {"sha256": _sha256(p), "size": st.st_size,
                                                  "mode": oct(st.st_mode & 0o7777)}
            except OSError:
                continue
    return snap


def save_baseline(root: str, out: str) -> int:
    snap = snapshot(root)
    Path(out).write_text(json.dumps(snap, indent=2, sort_keys=True))
    return len(snap)


def compare(root: str, baseline_path: str) -> dict:
    old = json.loads(Path(baseline_path).read_text())
    new = snapshot(root)
    return {
        "added": sorted(set(new) - set(old)),
        "deleted": sorted(set(old) - set(new)),
        "modified": sorted(p for p in set(old) & set(new) if old[p]["sha256"] != new[p]["sha256"]),
        "permission_changed": sorted(p for p in set(old) & set(new)
                                     if old[p]["mode"] != new[p]["mode"]),
    }
