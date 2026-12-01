from __future__ import annotations

import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List

from .ui import C, color
from .helpers import progress_bar, row, section
from .http import HTTPEngine
from .detector import SQLiDetector

# ═══════════════════════════════════════════════════════════════
#   BATCH SCANNER
# ═══════════════════════════════════════════════════════════════

class BatchScanner:

    def __init__(self, http: HTTPEngine):
        self.http = http

    def scan(self, targets_file: str) -> List[Dict]:
        results: List[Dict] = []
        if not os.path.exists(targets_file):
            print(color(f"  [✘] File not found: {targets_file}", C.RED))
            return results

        urls: List[str] = []
        with open(targets_file, errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    if not line.startswith("http"):
                        line = "http://" + line
                    urls.append(line)

        if not urls:
            print(color("  [!] No valid URLs found in file.", C.YELLOW))
            return results

        print(color(f"  [*] Loaded {len(urls)} target(s)", C.DIM))
        section("Batch Results")
        print("  " + color("│", C.YELLOW) + "  " +
              color("STATUS".ljust(10), C.DIM) +
              color("DB".ljust(14), C.DIM) +
              color("WAF".ljust(18), C.DIM) +
              color("URL", C.DIM))
        print(color("  " + "─" * 75, C.DIM))

        detector = SQLiDetector(self.http)

        for idx, url in enumerate(urls, 1):
            print(progress_bar(idx, len(urls)), end="\r", flush=True)

            resp = self.http.get(url)
            if resp.get("error"):
                status  = "ERROR"
                db_type = "—"
                waf     = "—"
            else:
                status  = str(resp["status"])
                db, _   = detector.check_errors(resp["body"])
                db_type = db or "—"
                waf     = detector.detect_waf(resp) or "—"

            # Quick param test
            parsed  = urllib.parse.urlparse(url)
            qparams = urllib.parse.parse_qs(parsed.query)
            vuln    = False
            if qparams:
                for param in list(qparams.keys())[:2]:
                    for probe in ["'", '" OR "1"="1']:
                        resp2 = detector.inject_get_param(url, param, probe)
                        if resp2.get("body"):
                            db2, _ = detector.check_errors(resp2["body"])
                            if db2:
                                db_type = db2
                                vuln    = True
                                break
                    if vuln:
                        break

            clr = C.RED if vuln else C.WHITE
            entry = {
                "url":    url,
                "status": status,
                "db":     db_type,
                "waf":    waf,
                "vuln":   vuln,
            }
            results.append(entry)

            # Clear progress bar line
            print(" " * 50, end="\r")
            print("  " + color("│", C.YELLOW) + "  " +
                  color(status.ljust(10), C.DIM) +
                  color(db_type.ljust(14), clr) +
                  color(waf.ljust(18), C.YELLOW if waf != "—" else C.DIM) +
                  color(url[:42], clr))

        vulns = [r for r in results if r.get("vuln")]
        section("Batch Summary")
        row("Total targets",  str(len(results)))
        row("Vulnerable",     str(len(vulns)),
            val_color=C.RED + C.BOLD if vulns else C.GREEN)
        row("WAF protected",
            str(sum(1 for r in results if r["waf"] != "—")))
        row("Errors",
            str(sum(1 for r in results if r["status"] == "ERROR")))

        return results


