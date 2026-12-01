from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional

# ═══════════════════════════════════════════════════════════════
#   HTTP ENGINE
# ═══════════════════════════════════════════════════════════════

class HTTPEngine:

    DEFAULT_UA = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    )

    def __init__(self,
                 timeout: int   = 10,
                 delay: float   = 0.0,
                 cookie: str    = "",
                 headers: Optional[Dict] = None,
                 proxy: str     = "",
                 follow_redirects: bool = True,
                 max_redirects: int = 5):
        self.timeout          = timeout
        self.delay            = delay
        self.cookie           = cookie
        self.extra_headers    = headers or {}
        self.proxy            = proxy
        self.follow_redirects = follow_redirects
        self.max_redirects    = max_redirects
        self._request_count   = 0
        self._ctx = self._build_ssl_ctx()
        self._opener = self._build_opener()

    def _build_ssl_ctx(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        return ctx

    def _build_opener(self) -> urllib.request.OpenerDirector:
        handlers: List = []
        if self.proxy:
            proxy_handler = urllib.request.ProxyHandler({
                "http":  self.proxy,
                "https": self.proxy,
            })
            handlers.append(proxy_handler)
        if not self.follow_redirects:
            # Do not follow redirects
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None
            handlers.append(NoRedirect())
        handlers.append(urllib.request.HTTPSHandler(context=self._ctx))
        return urllib.request.build_opener(*handlers)

    # ── Public interface ──────────────────────────────────────

    def get(self, url: str) -> Dict:
        return self._request(url, method="GET")

    def post(self, url: str, data: Dict) -> Dict:
        return self._request(url, method="POST", post_data=data)

    def custom(self, url: str, method: str = "GET",
               extra_headers: Optional[Dict] = None,
               post_data: Optional[Dict] = None) -> Dict:
        return self._request(url, method=method,
                             post_data=post_data,
                             extra_headers=extra_headers or {})

    @property
    def request_count(self) -> int:
        return self._request_count

    # ── Core request ─────────────────────────────────────────

    def _request(self, url: str, method: str = "GET",
                 post_data: Optional[Dict] = None,
                 extra_headers: Optional[Dict] = None) -> Dict:
        result: Dict = {
            "url":     url,
            "status":  0,
            "body":    "",
            "headers": {},
            "length":  0,
            "elapsed": 0.0,
            "error":   "",
            "redirect_url": "",
        }
        if self.delay > 0:
            time.sleep(self.delay)

        start = time.time()
        try:
            hdrs: Dict[str, str] = {
                "User-Agent":      self.DEFAULT_UA,
                "Accept":          "text/html,application/xhtml+xml,*/*;q=0.9",
                "Accept-Language": "en-US,en;q=0.9",
                "Accept-Encoding": "identity",
                "Connection":      "close",
                "Cache-Control":   "no-cache",
            }
            if self.cookie:
                hdrs["Cookie"] = self.cookie
            hdrs.update(self.extra_headers)
            if extra_headers:
                hdrs.update(extra_headers)

            if post_data is not None:
                encoded = urllib.parse.urlencode(post_data).encode("utf-8")
                hdrs["Content-Type"]   = "application/x-www-form-urlencoded"
                hdrs["Content-Length"] = str(len(encoded))
                req = urllib.request.Request(url, data=encoded, headers=hdrs, method="POST")
            else:
                req = urllib.request.Request(url, headers=hdrs, method=method)

            resp = self._opener.open(req, timeout=self.timeout)
            elapsed = time.time() - start
            self._request_count += 1

            body = resp.read(1024 * 512).decode("utf-8", "ignore")  # 512 KB cap
            result["status"]       = resp.getcode()
            result["body"]         = body
            result["headers"]      = dict(resp.headers)
            result["length"]       = len(body)
            result["elapsed"]      = round(elapsed, 3)
            result["redirect_url"] = resp.geturl() if resp.geturl() != url else ""

        except urllib.error.HTTPError as e:
            elapsed = time.time() - start
            try:
                body = e.read(1024 * 256).decode("utf-8", "ignore")
                result["status"]  = e.code
                result["body"]    = body
                result["headers"] = dict(e.headers)
                result["length"]  = len(body)
            except Exception:
                result["status"] = e.code
            result["elapsed"] = round(elapsed, 3)
            self._request_count += 1

        except urllib.error.URLError as e:
            result["error"]   = str(e.reason)[:120]
            result["elapsed"] = round(time.time() - start, 3)

        except socket.timeout:
            result["error"]   = "Connection timed out"
            result["elapsed"] = round(time.time() - start, 3)

        except Exception as e:
            result["error"]   = str(e)[:120]
            result["elapsed"] = round(time.time() - start, 3)

        return result


