from __future__ import annotations

import os
import re
import sys

# ═══════════════════════════════════════════════════════════════
#   TERMINAL COLORS
# ═══════════════════════════════════════════════════════════════

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    UNDER   = "\033[4m"

    @staticmethod
    def supports_color() -> bool:
        """Detect if the terminal supports ANSI color codes."""
        if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
            return False
        term = os.environ.get("TERM", "")
        return term not in ("dumb", "")

_USE_COLOR = C.supports_color()

def color(text: str, clr: str) -> str:
    if _USE_COLOR:
        return clr + str(text) + C.RESET
    return str(text)

def strip_color(text: str) -> str:
    """Remove ANSI escape codes from a string."""
    return re.sub(r'\033\[[0-9;]*m', '', text)


