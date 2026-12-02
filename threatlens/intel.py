"""Tiny threat-intelligence feed loader (CSV: indicator,type,source,confidence,description)."""
import csv
from typing import Dict


def load_iocs(path: str) -> Dict[str, dict]:
    iocs = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row.get("type") == "ip":
                iocs[row["indicator"].strip()] = row
    return iocs
