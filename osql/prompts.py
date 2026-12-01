from __future__ import annotations

from typing import Any, Optional

from . import session
from .ui import C, color
from .helpers import safe_input
from .http import HTTPEngine
from .report import export_csv, export_report
from .session import make_http

# ═══════════════════════════════════════════════════════════════
#   MODULE HELPERS
# ═══════════════════════════════════════════════════════════════

def get_target(prompt: str = "Target URL") -> Optional[str]:
    raw = safe_input(color(f"\n  [»] {prompt}: ", C.CYAN))
    if not raw:
        return None
    if not raw.startswith("http"):
        raw = "http://" + raw
    return raw

def get_http(proxy: str = "") -> HTTPEngine:
    cookie  = safe_input(color("  [»] Cookie (optional, Enter to skip): ", C.CYAN))
    raw_del = safe_input(color("  [»] Delay between requests (s) [0.3]: ", C.CYAN), "0.3")
    try:
        delay = float(raw_del)
    except ValueError:
        delay = 0.3
    return make_http(cookie=cookie, delay=delay, proxy=proxy)

def ask_export(result: Any, label: str):
    """Prompt user for export format."""
    print()
    choice = safe_input(
        color("  [?] Export? [J]SON / [C]SV / [N]o: ", C.YELLOW), "N"
    ).upper()
    if choice == "J":
        export_report(result, label, output_path=session._output_path)
    elif choice == "C":
        findings = (result.get("findings") or
                    result.get("targets") or [])
        if isinstance(findings, list):
            export_csv(findings, label)
        else:
            print(color("  [!] CSV export requires a flat findings list.", C.YELLOW))


