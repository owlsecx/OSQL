from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from typing import Dict

from . import logger
from .ui import C, color
from .helpers import row, section, ts
from .http import HTTPEngine
from .payloads import ERROR_PAYLOADS
from .detector import SQLiDetector

# ═══════════════════════════════════════════════════════════════
#   URL SCANNER
# ═══════════════════════════════════════════════════════════════

class URLScanner:

    def __init__(self, http: HTTPEngine):
        self.http     = http
        self.detector = SQLiDetector(http)

    def scan(self, url: str) -> Dict:
        result: Dict = {
            "url":       url,
            "params":    [],
            "findings":  [],
            "waf":       "",
            "db_type":   "",
            "tested":    0,
            "timestamp": ts(),
        }

        parsed  = urllib.parse.urlparse(url)
        qparams = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if not qparams:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[!] No GET parameters found in URL.", C.YELLOW))
            print("  " + color("│", C.YELLOW) + "  " +
                  color("    Example: http://site.com/page.php?id=1", C.DIM))
            return result

        param_names = list(qparams.keys())
        result["params"] = param_names

        section("Target Information")
        row("URL",    url[:60])
        row("Params", ", ".join(param_names))

        # Baseline
        section("Baseline Request")
        baseline_resp = self.http.get(url)
        if baseline_resp.get("error"):
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✘] " + baseline_resp["error"], C.RED))
            return result
        row("Status",  str(baseline_resp["status"]))
        row("Length",  str(baseline_resp["length"]) + " bytes")
        row("Time",    str(baseline_resp["elapsed"]) + "s")

        # WAF check
        waf = self.detector.detect_waf(baseline_resp)
        if waf:
            result["waf"] = waf
            row("WAF", waf, val_color=C.YELLOW)
            logger._logger.warn(f"WAF detected: {waf} on {url}")

        # Header-based DB hint
        db_hint = self.detector.detect_db_from_headers(baseline_resp)
        if db_hint:
            row("DB Hint", db_hint + " (from headers)", val_color=C.YELLOW)

        # Test each parameter
        for param in param_names:
            section("Testing Parameter: " + param)
            print("  " + color("│", C.YELLOW) + "  " +
                  color("PAYLOAD".ljust(48), C.DIM) +
                  color("STATUS".ljust(8), C.DIM) +
                  color("LEN".ljust(8), C.DIM) +
                  color("RESULT", C.DIM))
            print(color("  " + "─" * 75, C.DIM))

            found = False
            for idx, payload in enumerate(ERROR_PAYLOADS):
                result["tested"] += 1
                resp = self.detector.inject_get_param(url, param, payload)

                if resp.get("error"):
                    continue

                db_type, matched = self.detector.check_errors(resp["body"])
                status = resp["status"]
                length = resp["length"]
                diff   = abs(length - baseline_resp["length"])

                if db_type:
                    result["db_type"] = db_type
                    finding = {
                        "type":     "error-based",
                        "param":    param,
                        "payload":  payload,
                        "db":       db_type,
                        "evidence": (matched or "")[:80],
                        "status":   status,
                    }
                    result["findings"].append(finding)
                    print("  " + color("│", C.YELLOW) + "  " +
                          color("[VULN]", C.RED + C.BOLD) + "  " +
                          color(payload[:40].ljust(42), C.RED) +
                          color(str(status).ljust(8), C.DIM) +
                          color(str(length).ljust(8), C.DIM) +
                          color("DB: " + db_type, C.RED + C.BOLD))
                    logger._logger.vuln(f"error-based SQLi: param={param} db={db_type} payload={payload}")
                    found = True
                    break

                if diff > 500:
                    clr = C.YELLOW
                    res = f"Diff +{diff}"
                elif diff > 200:
                    clr = C.CYAN
                    res = f"Diff +{diff}"
                else:
                    clr = C.DIM
                    res = "OK"

                short_payload = payload[:40].ljust(42)
                print("  " + color("│", C.YELLOW) + "  " +
                      color("       " + short_payload, clr) +
                      color(str(status).ljust(8), C.DIM) +
                      color(str(length).ljust(8), C.DIM) +
                      color(res, clr))

        return result


