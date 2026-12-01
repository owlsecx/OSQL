from __future__ import annotations

import datetime
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional, Tuple

from .ui import C, color

# ═══════════════════════════════════════════════════════════════
#   HELPERS
# ═══════════════════════════════════════════════════════════════

def clear():
    os.system("cls" if os.name == "nt" else "clear")

def pause():
    try:
        input(color("\n  [↩] Press Enter to return to main menu...", C.YELLOW))
    except (KeyboardInterrupt, EOFError):
        pass

def print_header(title: str):
    print()
    print(color("─" * 62, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * 62, C.CYAN))

def section(title: str):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))

def row(key: str, val: str, width: int = 22, val_color: Optional[str] = None):
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))

def ts() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S")

def progress_bar(current: int, total: int, width: int = 30) -> str:
    if total == 0:
        return ""
    pct   = current / total
    filled = int(width * pct)
    bar   = "█" * filled + "░" * (width - filled)
    return color(f"  [{bar}] {current}/{total}", C.DIM)

def safe_input(prompt: str, default: str = "") -> str:
    """Input with EOFError and KeyboardInterrupt protection."""
    try:
        val = input(prompt).strip()
        return val if val else default
    except (EOFError, KeyboardInterrupt):
        print()
        return default

def validate_url(url: str) -> Tuple[bool, str]:
    """Validate and normalize a URL. Returns (valid, normalized_url)."""
    url = url.strip().strip('"').strip("'")
    if not url:
        return False, ""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    try:
        parsed = urllib.parse.urlparse(url)
        if not parsed.netloc:
            return False, url
        # Basic hostname check
        socket.getaddrinfo(parsed.hostname, None)
        return True, url
    except (socket.gaierror, socket.herror, ValueError):
        return False, url


