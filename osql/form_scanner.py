from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List

from . import logger
from .ui import C, color
from .helpers import row, section, ts
from .http import HTTPEngine
from .payloads import ERROR_PAYLOADS
from .detector import SQLiDetector

# ═══════════════════════════════════════════════════════════════
#   FORM SCANNER
# ═══════════════════════════════════════════════════════════════

class FormScanner:

    def __init__(self, http: HTTPEngine):
        self.http     = http
        self.detector = SQLiDetector(http)

    def scan(self, url: str) -> Dict:
        result: Dict = {
            "url":       url,
            "forms":     [],
            "findings":  [],
            "waf":       "",
            "tested":    0,
            "timestamp": ts(),
        }

        section("Fetching Page")
        resp = self.http.get(url)
        if resp.get("error") or not resp.get("body"):
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[✘] Cannot reach target: " + resp.get("error", ""), C.RED))
            return result

        row("Status", str(resp["status"]))
        row("Length", str(resp["length"]) + " bytes")

        waf = self.detector.detect_waf(resp)
        if waf:
            result["waf"] = waf
            row("WAF", waf, val_color=C.YELLOW)

        # Parse forms
        forms = self._parse_forms(resp["body"], url)
        result["forms"] = [{"action": f["action"], "method": f["method"],
                            "fields": list(f["fields"].keys())} for f in forms]

        section(f"Forms Found ({len(forms)})")
        if not forms:
            print("  " + color("│", C.YELLOW) + "  " +
                  color("[!] No forms detected on page.", C.YELLOW))
            return result

        for i, form in enumerate(forms):
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"Form {i+1}: ", C.CYAN) +
                  color(form["method"].upper().ljust(6), C.WHITE) +
                  color(form["action"][:50], C.DIM))
            for fname, ftype in form["fields"].items():
                print("  " + color("│", C.YELLOW) + "      " +
                      color(f"→ {fname.ljust(20)} [{ftype}]", C.DIM))

        # Test each form
        for i, form in enumerate(forms):
            section(f"Testing Form {i+1} — {form['action'][:40]}")
            action = form["action"]
            method = form["method"].upper()
            fields = form["fields"]

            for field_name, field_type in fields.items():
                if field_type in ("submit", "button", "image", "reset",
                                  "checkbox", "radio", "file", "hidden"):
                    continue

                baseline_data = {k: "test" for k in fields}
                if method == "POST":
                    base_resp2 = self.http.post(action, baseline_data)
                else:
                    qstr = urllib.parse.urlencode(baseline_data)
                    base_resp2 = self.http.get(action + "?" + qstr)
                base_len = base_resp2.get("length", 0)

                for payload in ERROR_PAYLOADS[:20]:
                    result["tested"] += 1
                    test_data = {k: ("test" if k != field_name else payload)
                                 for k in fields}

                    if method == "POST":
                        resp2 = self.http.post(action, test_data)
                    else:
                        qstr  = urllib.parse.urlencode(test_data)
                        resp2 = self.http.get(action + "?" + qstr)

                    if resp2.get("error"):
                        continue

                    db_type, matched = self.detector.check_errors(resp2["body"])
                    diff = abs(resp2.get("length", 0) - base_len)
                    clr_p = payload[:38].ljust(40)

                    if db_type:
                        finding = {
                            "type":     "error-based",
                            "form":     action[:80],
                            "field":    field_name,
                            "payload":  payload,
                            "db":       db_type,
                            "evidence": (matched or "")[:80],
                        }
                        result["findings"].append(finding)
                        print("  " + color("│", C.YELLOW) + "  " +
                              color("[VULN]", C.RED + C.BOLD) + "  " +
                              color(f"field={field_name} ", C.WHITE) +
                              color(f"db={db_type}", C.RED + C.BOLD))
                        print("  " + color("│", C.YELLOW) + "      " +
                              color("payload: " + payload[:55], C.RED))
                        logger._logger.vuln(f"form SQLi: field={field_name} db={db_type}")
                        break
                    else:
                        indicator = ""
                        if diff > 300:
                            indicator = color(f" [diff={diff}]", C.YELLOW)
                        print("  " + color("│", C.YELLOW) + "  " +
                              color("       " + clr_p, C.DIM) +
                              color(field_name[:20], C.DIM) +
                              indicator)

        return result

    def _parse_forms(self, html_body: str, base_url: str) -> List[Dict]:
        forms: List[Dict] = []
        parsed_base = urllib.parse.urlparse(base_url)
        base = parsed_base.scheme + "://" + parsed_base.netloc

        form_blocks = re.findall(
            r'<form[^>]*>(.*?)</form>',
            html_body, re.IGNORECASE | re.DOTALL
        )
        form_tags = re.findall(r'<form([^>]*)>', html_body, re.IGNORECASE)

        for i, tag_attrs in enumerate(form_tags):
            action_m = re.search(r'action=["\']([^"\']*)["\']', tag_attrs, re.IGNORECASE)
            method_m = re.search(r'method=["\']([^"\']*)["\']', tag_attrs, re.IGNORECASE)

            action = action_m.group(1).strip() if action_m else base_url
            method = method_m.group(1).strip().lower() if method_m else "get"

            if not action:
                action = base_url
            elif action.startswith("//"):
                action = parsed_base.scheme + ":" + action
            elif action.startswith("/"):
                action = base + action
            elif not action.startswith("http"):
                # Relative path
                base_path = "/".join(parsed_base.path.split("/")[:-1])
                action = parsed_base.scheme + "://" + parsed_base.netloc + base_path + "/" + action

            fields: Dict[str, str] = {}
            if i < len(form_blocks):
                block = form_blocks[i]
                inputs = re.findall(r'<input([^>]*)>', block, re.IGNORECASE)
                for inp in inputs:
                    name_m = re.search(r'name=["\']([^"\']*)["\']', inp, re.IGNORECASE)
                    type_m = re.search(r'type=["\']([^"\']*)["\']', inp, re.IGNORECASE)
                    if name_m:
                        fname = name_m.group(1)
                        ftype = type_m.group(1).lower() if type_m else "text"
                        fields[fname] = ftype
                textareas = re.findall(
                    r'<textarea[^>]*name=["\']([^"\']*)["\']',
                    block, re.IGNORECASE
                )
                for ta in textareas:
                    fields[ta] = "textarea"
                selects = re.findall(
                    r'<select[^>]*name=["\']([^"\']*)["\']',
                    block, re.IGNORECASE
                )
                for sel in selects:
                    fields[sel] = "select"

            if fields:
                forms.append({
                    "action": action,
                    "method": method,
                    "fields": fields,
                })
        return forms


