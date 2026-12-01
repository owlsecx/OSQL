from __future__ import annotations

from typing import Dict, List, Optional

from .http import HTTPEngine

# ═══════════════════════════════════════════════════════════════
#   SESSION
# ═══════════════════════════════════════════════════════════════

_session: List[Dict] = []
_output_path: Optional[str] = None


def make_http(cookie: str = "", delay: float = 0.3,
              timeout: int = 10, proxy: str = "") -> HTTPEngine:
    return HTTPEngine(timeout=timeout, delay=delay,
                      cookie=cookie, proxy=proxy)


