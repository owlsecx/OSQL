from __future__ import annotations

import csv
import datetime
import json
from typing import Any, Dict, List, Optional

from . import logger
from .ui import C, color
from .helpers import section

# ═══════════════════════════════════════════════════════════════
#   REPORT EXPORT
# ═══════════════════════════════════════════════════════════════

def export_report(data: Any, label: str = "report",
                  output_path: Optional[str] = None) -> str:
    """Export scan results to a JSON file. Returns the file path."""
    ts_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    if output_path:
        path = output_path
    else:
        path = f"osql_{label}_{ts_str}.json"

    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)
        print(color(f"  [✔] Report saved: {path}", C.GREEN))
        logger._logger.info(f"Report exported: {path}")
        return path
    except OSError as e:
        print(color(f"  [✘] Cannot save report: {e}", C.RED))
        return ""

def export_csv(findings: List[Dict], label: str = "report") -> str:
    """Export findings to CSV format."""
    ts_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path   = f"osql_{label}_{ts_str}.csv"
    if not findings:
        print(color("  [!] No findings to export.", C.YELLOW))
        return ""
    try:
        keys: List[str] = []
        for item in findings:
            for k in item.keys():
                if k not in keys:
                    keys.append(k)
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            writer.writerows(findings)
        print(color(f"  [✔] CSV saved: {path}", C.GREEN))
        return path
    except OSError as e:
        print(color(f"  [✘] Cannot save CSV: {e}", C.RED))
        return ""

def print_findings_summary(findings: List[Dict], label: str = ""):
    if not findings:
        print("  " + color("│", C.YELLOW) + "  " +
              color("[✔] No SQL injection found.", C.GREEN))
        return
    section("Vulnerability Summary" + (f" — {label}" if label else ""))
    for f in findings:
        ftype = f.get("type", "")
        db    = f.get("db", "")
        param = f.get("param", "") or f.get("field", "") or f.get("header", "")
        clr   = C.RED + C.BOLD
        print("  " + color("│", C.YELLOW) + "  " +
              color("[VULN]", clr) + "  " +
              color(ftype.ljust(18), C.WHITE) +
              color((f"param={param}").ljust(24) if param else "", C.CYAN) +
              color(f"db={db}" if db else "", C.RED))


