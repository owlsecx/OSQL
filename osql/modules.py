from __future__ import annotations

import os

from . import session
from .ui import C, color
from .banner import disclaimer
from .helpers import print_header, safe_input
from .url_scanner import URLScanner
from .form_scanner import FormScanner
from .blind_scanner import BlindScanner
from .error_analyser import ErrorAnalyser
from .header_scanner import HeaderScanner
from .batch_scanner import BatchScanner
from .report import print_findings_summary
from .session import make_http
from .prompts import ask_export, get_http, get_target

# ═══════════════════════════════════════════════════════════════
#   MODULES
# ═══════════════════════════════════════════════════════════════

def module_url(proxy: str = ""):
    print_header("URL Scanner — GET Parameter Injection")
    disclaimer()
    url = get_target("Target URL (with parameters, e.g. http://site.com/page.php?id=1)")
    if not url:
        return
    http   = get_http(proxy=proxy)
    result = URLScanner(http).scan(url)
    print_findings_summary(result["findings"])
    session._session.append({"type": "url", "target": url, "result": result})
    ask_export(result, "url")

def module_form(proxy: str = ""):
    print_header("Form Scanner — POST Form Injection")
    disclaimer()
    url = get_target("Target URL (page with HTML forms)")
    if not url:
        return
    http   = get_http(proxy=proxy)
    result = FormScanner(http).scan(url)
    print_findings_summary(result["findings"])
    session._session.append({"type": "form", "target": url, "result": result})
    ask_export(result, "form")

def module_blind(proxy: str = ""):
    print_header("Blind SQLi Scanner — Boolean & Time-Based")
    disclaimer()
    url = get_target("Target URL (with parameters)")
    if not url:
        return
    raw_thresh = safe_input(
        color("  [»] Time delay threshold (s) [4]: ", C.CYAN), "4"
    )
    try:
        threshold = float(raw_thresh)
    except ValueError:
        threshold = 4.0
    param  = safe_input(color("  [»] Specific parameter (Enter = all): ", C.CYAN))
    http   = get_http(proxy=proxy)
    result = BlindScanner(http, time_threshold=threshold).scan(url, param or None)
    print_findings_summary(result["findings"])
    session._session.append({"type": "blind", "target": url, "result": result})
    ask_export(result, "blind")

def module_error(proxy: str = ""):
    print_header("Error Analyser — Database Fingerprinting")
    disclaimer()
    url = get_target("Target URL")
    if not url:
        return
    http   = get_http(proxy=proxy)
    result = ErrorAnalyser(http).analyse(url)
    session._session.append({"type": "error", "target": url, "result": result})
    ask_export(result, "error")

def module_batch(proxy: str = ""):
    print_header("Batch Scanner — Multiple Targets")
    disclaimer()
    path = safe_input(color("\n  [»] Targets file (one URL per line): ", C.CYAN))
    path = path.strip('"').strip("'")
    if not path or not os.path.exists(path):
        print(color(f"  [✘] File not found: {path}", C.RED))
        return
    raw_del = safe_input(
        color("  [»] Delay between requests (s) [0.5]: ", C.CYAN), "0.5"
    )
    try:
        delay = float(raw_del)
    except ValueError:
        delay = 0.5
    http    = make_http(delay=delay, proxy=proxy)
    results = BatchScanner(http).scan(path)
    session._session.append({"type": "batch", "file": path, "results": results})
    ask_export({"targets": results}, "batch")

def module_headers(proxy: str = ""):
    print_header("Header Injection Scanner")
    disclaimer()
    url = get_target("Target URL")
    if not url:
        return
    http   = get_http(proxy=proxy)
    result = HeaderScanner(http).scan(url)
    print_findings_summary(result["findings"])
    session._session.append({"type": "headers", "target": url, "result": result})
    ask_export(result, "headers")


