from __future__ import annotations

import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, Optional

from . import logger
from .ui import C, color
from .helpers import row, section, ts
from .http import HTTPEngine
from .payloads import BLIND_BOOL_PAIRS, TIME_PAYLOADS
from .detector import SQLiDetector

# ═══════════════════════════════════════════════════════════════
#   BLIND SQLI SCANNER
# ═══════════════════════════════════════════════════════════════

class BlindScanner:

    def __init__(self, http: HTTPEngine, time_threshold: float = 4.0):
        self.http           = http
        self.detector       = SQLiDetector(http)
        self.time_threshold = time_threshold

    def scan(self, url: str, param: Optional[str] = None) -> Dict:
        result: Dict = {
            "url":       url,
            "param":     param or "auto",
            "findings":  [],
            "tested":    0,
            "timestamp": ts(),
        }

        parsed  = urllib.parse.urlparse(url)
        qparams = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if not qparams:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[!] No GET parameters in URL.", C.YELLOW))
            return result

        params_to_test = ([param] if (param and param in qparams)
                          else list(qparams.keys()))

        # Baseline
        section("Baseline")
        base_resp = self.http.get(url)
        if base_resp.get("error"):
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✘] " + base_resp["error"], C.RED))
            return result

        base_len  = base_resp["length"]
        base_time = base_resp["elapsed"]
        row("Base length", str(base_len) + " bytes")
        row("Base time",   str(base_time) + "s")

        for param_name in params_to_test:
            # Boolean-based
            section("Boolean-Based Blind — Parameter: " + param_name)
            print("  " + color("│", C.YELLOW) + "  " +
                  color("TRUE PAYLOAD".ljust(45), C.DIM) +
                  color("LEN_T".ljust(10), C.DIM) +
                  color("LEN_F".ljust(10), C.DIM) +
                  color("DIFF", C.DIM))
            print(color("  " + "─" * 75, C.DIM))

            for true_pl, false_pl in BLIND_BOOL_PAIRS:
                result["tested"] += 2

                resp_true  = self.detector.inject_get_param(url, param_name, true_pl)
                resp_false = self.detector.inject_get_param(url, param_name, false_pl)

                if resp_true.get("error") or resp_false.get("error"):
                    continue

                len_t = resp_true["length"]
                len_f = resp_false["length"]
                diff  = abs(len_t - len_f)

                clr     = C.GREEN
                verdict = "OK"
                if diff > 50 and len_t != len_f:
                    clr     = C.RED
                    verdict = f"DIFF={diff} — POSSIBLE BLIND"
                    finding = {
                        "type":          "boolean-blind",
                        "param":         param_name,
                        "true_payload":  true_pl,
                        "false_payload": false_pl,
                        "len_true":      len_t,
                        "len_false":     len_f,
                        "diff":          diff,
                    }
                    result["findings"].append(finding)
                    logger._logger.vuln(f"boolean-blind SQLi: param={param_name} diff={diff}")

                print("  " + color("│", C.YELLOW) + "  " +
                      color(true_pl[:43].ljust(45), C.WHITE) +
                      color(str(len_t).ljust(10), C.DIM) +
                      color(str(len_f).ljust(10), C.DIM) +
                      color(verdict, clr))

            # Time-based
            section("Time-Based Blind — Parameter: " + param_name)
            row("Threshold", str(self.time_threshold) + "s")
            print()
            print("  " + color("│", C.YELLOW) + "  " +
                  color("PAYLOAD".ljust(52), C.DIM) +
                  color("DB".ljust(14), C.DIM) +
                  color("TIME", C.DIM))
            print(color("  " + "─" * 75, C.DIM))

            for payload, db_hint in TIME_PAYLOADS:
                result["tested"] += 1
                t0    = time.time()
                resp  = self.detector.inject_get_param(url, param_name, payload)
                elapsed = time.time() - t0

                # Respect the engine's own elapsed if available
                if resp.get("elapsed", 0) > elapsed:
                    elapsed = resp["elapsed"]

                if resp.get("error") and elapsed < self.time_threshold:
                    continue

                is_delayed = elapsed >= self.time_threshold
                clr        = C.RED if is_delayed else C.DIM
                verdict    = str(round(elapsed, 2)) + "s"
                tag        = " [DELAYED!]" if is_delayed else ""

                print("  " + color("│", C.YELLOW) + "  " +
                      color(payload[:50].ljust(52),
                            C.WHITE if is_delayed else C.DIM) +
                      color(db_hint.ljust(14),
                            C.CYAN if is_delayed else C.DIM) +
                      color(verdict + tag, clr))

                if is_delayed:
                    finding = {
                        "type":    "time-based",
                        "param":   param_name,
                        "payload": payload,
                        "db":      db_hint,
                        "delay":   round(elapsed, 2),
                    }
                    result["findings"].append(finding)
                    logger._logger.vuln(f"time-based SQLi: param={param_name} db={db_hint} delay={elapsed:.2f}s")

        return result


