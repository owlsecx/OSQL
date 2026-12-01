from __future__ import annotations

from typing import Dict

from . import logger
from .ui import C, color
from .helpers import row, section, ts
from .http import HTTPEngine
from .payloads import INJECTABLE_HEADERS
from .detector import SQLiDetector

# ═══════════════════════════════════════════════════════════════
#   HEADER INJECTION SCANNER
# ═══════════════════════════════════════════════════════════════

class HeaderScanner:
    """Tests SQL injection via injectable HTTP headers."""

    def __init__(self, http: HTTPEngine):
        self.http     = http
        self.detector = SQLiDetector(http)

    def scan(self, url: str) -> Dict:
        result: Dict = {
            "url":       url,
            "findings":  [],
            "tested":    0,
            "timestamp": ts(),
        }

        section("Baseline")
        base_resp = self.http.get(url)
        if base_resp.get("error"):
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✘] " + base_resp["error"], C.RED))
            return result

        base_len = base_resp["length"]
        row("Base length", str(base_len) + " bytes")
        row("Base status", str(base_resp["status"]))

        payloads = ["'", "' OR '1'='1", "\" OR \"1\"=\"1",
                    "1 AND 1=1", "1 AND 1=2"]

        for header in INJECTABLE_HEADERS:
            section(f"Testing Header: {header}")
            print("  " + color("│", C.YELLOW) + "  " +
                  color("PAYLOAD".ljust(32), C.DIM) +
                  color("STATUS".ljust(8), C.DIM) +
                  color("RESULT", C.DIM))
            print(color("  " + "─" * 65, C.DIM))

            for payload in payloads:
                result["tested"] += 1
                resp = self.detector.inject_header(url, header, payload)
                if resp.get("error"):
                    continue

                db_type, matched = self.detector.check_errors(resp["body"])
                status = resp["status"]
                diff   = abs(resp["length"] - base_len)

                if db_type:
                    finding = {
                        "type":    "header-based",
                        "header":  header,
                        "payload": payload,
                        "db":      db_type,
                        "evidence": (matched or "")[:80],
                    }
                    result["findings"].append(finding)
                    print("  " + color("│", C.YELLOW) + "  " +
                          color("[VULN]", C.RED + C.BOLD) + "  " +
                          color(f"header={header}", C.WHITE) + " " +
                          color(f"db={db_type}", C.RED + C.BOLD))
                    logger._logger.vuln(f"header SQLi: {header} db={db_type}")
                    break
                else:
                    ind = f" [diff={diff}]" if diff > 200 else ""
                    print("  " + color("│", C.YELLOW) + "  " +
                          color(payload[:30].ljust(32), C.DIM) +
                          color(str(status).ljust(8), C.DIM) +
                          color("OK" + ind, C.DIM))

        return result


