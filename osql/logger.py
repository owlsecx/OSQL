from __future__ import annotations

import datetime
import threading
from typing import Any, Optional

from .ui import C, color, strip_color

# ═══════════════════════════════════════════════════════════════
#   LOGGER
# ═══════════════════════════════════════════════════════════════

class OSQLLogger:
    """Thread-safe logger that writes to file and optionally to stdout."""

    _lock = threading.Lock()

    def __init__(self, log_file: Optional[str] = None):
        self._log_file = log_file
        self._fh: Optional[Any] = None
        if log_file:
            try:
                self._fh = open(log_file, "a", encoding="utf-8")
            except OSError as e:
                print(color(f"  [!] Cannot open log file: {e}", C.YELLOW))

    def _write(self, level: str, msg: str):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] [{level}] {strip_color(msg)}"
        if self._fh:
            with self._lock:
                self._fh.write(line + "\n")
                self._fh.flush()

    def info(self, msg: str):    self._write("INFO", msg)
    def warn(self, msg: str):    self._write("WARN", msg)
    def vuln(self, msg: str):    self._write("VULN", msg)
    def error(self, msg: str):   self._write("ERROR", msg)

    def close(self):
        if self._fh:
            self._fh.close()
            self._fh = None

_logger = OSQLLogger()


