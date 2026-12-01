from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

from .http import HTTPEngine
from .payloads import DB_ERRORS, WAF_SIGNATURES

# ═══════════════════════════════════════════════════════════════
#   CORE DETECTOR
# ═══════════════════════════════════════════════════════════════

class SQLiDetector:

    def __init__(self, http: HTTPEngine):
        self.http = http
        # Pre-compile all DB error patterns for performance
        self._compiled: Dict[str, List] = {
            db: [re.compile(p, re.IGNORECASE) for p in patterns]
            for db, patterns in DB_ERRORS.items()
        }

    def check_errors(self, body: str) -> Tuple[Optional[str], Optional[str]]:
        """Scan response body for DB error signatures."""
        if not body:
            return None, None
        body_lower = body.lower()
        for db_type, patterns in self._compiled.items():
            for pat in patterns:
                if pat.search(body_lower):
                    return db_type, pat.pattern
        return None, None

    def detect_waf(self, response: Dict) -> Optional[str]:
        """Detect WAF from response headers and body."""
        body_lower    = response.get("body", "").lower()
        headers_raw   = response.get("headers", {})
        headers_lower = {k.lower(): str(v).lower() for k, v in headers_raw.items()}
        combined      = body_lower + " " + " ".join(headers_lower.values())

        for waf, sigs in WAF_SIGNATURES.items():
            for sig in sigs:
                if sig.lower() in combined:
                    return waf

        status = response.get("status", 0)
        if status in (403, 406, 429, 503):
            return "Unknown WAF/Protection"
        return None

    def detect_db_from_headers(self, response: Dict) -> Optional[str]:
        """Try to fingerprint DB from Server/X-Powered-By headers."""
        headers = {k.lower(): str(v).lower()
                   for k, v in response.get("headers", {}).items()}
        powered = headers.get("x-powered-by", "")
        server  = headers.get("server", "")
        combined = server + " " + powered
        hints = {
            "mysql":      "MySQL",
            "mariadb":    "MySQL",
            "mssql":      "MSSQL",
            "sqlserver":  "MSSQL",
            "oracle":     "Oracle",
            "postgresql": "PostgreSQL",
            "postgres":   "PostgreSQL",
        }
        for hint, db in hints.items():
            if hint in combined:
                return db
        return None

    def baseline(self, url: str, method: str = "GET",
                 params: Optional[Dict] = None,
                 data: Optional[Dict] = None) -> Dict:
        if method == "POST" and data is not None:
            return self.http.post(url, data)
        return self.http.get(url)

    def inject_get_param(self, url: str, param: str, payload: str) -> Dict:
        """Replace a single GET parameter value with a payload."""
        try:
            parsed  = urllib.parse.urlparse(url)
            qparams = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            qparams[param] = [payload]
            new_query = urllib.parse.urlencode(qparams, doseq=True)
            injected_url = urllib.parse.urlunparse((
                parsed.scheme, parsed.netloc, parsed.path,
                parsed.params, new_query, parsed.fragment
            ))
            return self.http.get(injected_url)
        except Exception as e:
            return {"url": url, "status": 0, "body": "", "headers": {},
                    "length": 0, "elapsed": 0.0, "error": str(e)}

    def inject_post_param(self, url: str, form_data: Dict,
                          param: str, payload: str) -> Dict:
        new_data = dict(form_data)
        new_data[param] = payload
        return self.http.post(url, new_data)

    def inject_header(self, url: str, header: str, payload: str) -> Dict:
        return self.http.custom(url, extra_headers={header: payload})


