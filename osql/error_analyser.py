from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict

from . import logger
from .ui import C, color
from .helpers import row, section, ts
from .http import HTTPEngine
from .payloads import DB_ERRORS
from .detector import SQLiDetector

# ═══════════════════════════════════════════════════════════════
#   ERROR ANALYSER
# ═══════════════════════════════════════════════════════════════

class ErrorAnalyser:

    def __init__(self, http: HTTPEngine):
        self.http     = http
        self.detector = SQLiDetector(http)

    def analyse(self, url: str) -> Dict:
        result: Dict = {
            "url":       url,
            "db_type":   "",
            "errors":    [],
            "waf":       "",
            "server":    "",
            "findings":  [],
            "timestamp": ts(),
        }

        section("Probing Target")
        base_resp = self.http.get(url)
        if base_resp.get("error"):
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✘] " + base_resp["error"], C.RED))
            return result

        row("Status", str(base_resp["status"]))
        server = base_resp.get("headers", {}).get("Server", "")
        if server:
            result["server"] = server
            row("Server", server[:60], val_color=C.YELLOW)

        # Try to fingerprint DB from headers
        header_db = self.detector.detect_db_from_headers(base_resp)
        if header_db:
            row("DB (header)", header_db, val_color=C.YELLOW)

        waf = self.detector.detect_waf(base_resp)
        if waf:
            result["waf"] = waf
            row("WAF", waf, val_color=C.YELLOW)

        # Inject simple error-triggering payloads
        parsed  = urllib.parse.urlparse(url)
        qparams = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if not qparams:
            test_url = url + ("&" if "?" in url else "?") + "id=1'"
            resp = self.http.get(test_url)
            self._check_response(resp, result)
        else:
            for param in list(qparams.keys())[:3]:
                for payload in ["'", '"', "\\", "' OR '1'='1", "1 AND 1=2--"]:
                    resp = self.detector.inject_get_param(url, param, payload)
                    if self._check_response(resp, result):
                        break

        section("Database Fingerprinting")
        if result["db_type"]:
            row("Database", result["db_type"], val_color=C.RED + C.BOLD)
            row("Evidence",
                str(len(result["errors"])) + " error pattern(s) matched")
            for err in result["errors"][:5]:
                print("  " + color("│", C.YELLOW) + "      " +
                      color("→ " + err["pattern"][:55], C.YELLOW))
        else:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✔] No database errors detected.", C.GREEN))

        # Full pattern scan on baseline
        section("Full Error Pattern Scan")
        body_lower = base_resp["body"].lower()
        found_any  = False
        for db_name, patterns in DB_ERRORS.items():
            for pat in patterns:
                if re.search(pat, body_lower, re.IGNORECASE):
                    found_any = True
                    if db_name not in result["db_type"]:
                        result["db_type"] = db_name
                    result["errors"].append({"db": db_name, "pattern": pat})
                    print("  " + color("│", C.YELLOW) + "  " +
                          color("[!]", C.RED) + "  " +
                          color(db_name.ljust(14), C.CYAN) +
                          color(pat[:45], C.WHITE))
        if not found_any:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✔] No DB error patterns in page source.", C.GREEN))

        return result

    def _check_response(self, resp: Dict, result: Dict) -> bool:
        if resp.get("error") or not resp.get("body"):
            return False
        db_type, matched = self.detector.check_errors(resp["body"])
        if db_type:
            if not result["db_type"]:
                result["db_type"] = db_type
            result["errors"].append({"db": db_type, "pattern": matched or ""})
            result["findings"].append({
                "type":    "error-based",
                "db":      db_type,
                "pattern": matched or "",
            })
            logger._logger.vuln(f"error-based SQLi confirmed: db={db_type}")
            return True
        return False


