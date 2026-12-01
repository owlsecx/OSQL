from __future__ import annotations

import argparse

from . import logger
from . import session
from . import ui
from .logger import OSQLLogger
from .banner import VERSION, banner
from .url_scanner import URLScanner
from .form_scanner import FormScanner
from .blind_scanner import BlindScanner
from .error_analyser import ErrorAnalyser
from .header_scanner import HeaderScanner
from .batch_scanner import BatchScanner
from .report import export_report, print_findings_summary
from .session import make_http
from .menu import main_menu
from .selftest import run_self_test

#   CLI ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def main():

    p = argparse.ArgumentParser(
        prog="osql",
        description=f"OSQL — SQL Injection Scanner v{VERSION} — owlsec.org",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="For authorized security testing only.",
    )
    p.add_argument("-u",  "--url",     help="Target URL for GET param scan")
    p.add_argument("-f",  "--form",    help="Target URL for form scan")
    p.add_argument("-b",  "--blind",   help="Target URL for blind scan")
    p.add_argument("-e",  "--error",   help="Target URL for error analysis")
    p.add_argument("-B",  "--batch",   help="File with multiple target URLs")
    p.add_argument("-H",  "--headers", help="Target URL for header injection scan")
    p.add_argument("-c",  "--cookie",  help="Session cookie string", default="")
    p.add_argument("-d",  "--delay",   type=float, default=0.3,
                   help="Delay between requests in seconds (default: 0.3)")
    p.add_argument("-t",  "--timeout", type=int,   default=10,
                   help="HTTP request timeout in seconds (default: 10)")
    p.add_argument("-T",  "--thresh",  type=float, default=4.0,
                   help="Time-based blind SQLi delay threshold (default: 4.0)")
    p.add_argument("-p",  "--proxy",   default="",
                   help="HTTP/HTTPS proxy (e.g. http://127.0.0.1:8080)")
    p.add_argument("-o",  "--output",  default="",
                   help="Save JSON report to specific file path")
    p.add_argument("-l",  "--log",     default="",
                   help="Write activity log to file")
    p.add_argument("--no-color", action="store_true",
                   help="Disable ANSI color output")
    p.add_argument("--self-test", dest="self_test", action="store_true",
                    help="Offline self-test (no network)")
    p.add_argument("--version", action="version",
                   version=f"OSQL v{VERSION}")

    args = p.parse_args()
    if getattr(args, 'self_test', False):
        return run_self_test()

    # Apply global settings
    if args.no_color:
        ui._USE_COLOR = False

    if args.log:
        logger._logger = OSQLLogger(args.log)

    if args.output:
        session._output_path = args.output

    http = make_http(cookie=args.cookie, delay=args.delay,
                     timeout=args.timeout, proxy=args.proxy)
    ran  = False

    if args.url:
        banner()
        r = URLScanner(http).scan(args.url)
        print_findings_summary(r["findings"])
        if args.output:
            export_report(r, "url", output_path=args.output)
        ran = True

    if args.form:
        banner()
        r = FormScanner(http).scan(args.form)
        print_findings_summary(r["findings"])
        if args.output:
            export_report(r, "form", output_path=args.output)
        ran = True

    if args.blind:
        banner()
        r = BlindScanner(http, time_threshold=args.thresh).scan(args.blind)
        print_findings_summary(r["findings"])
        if args.output:
            export_report(r, "blind", output_path=args.output)
        ran = True

    if args.error:
        banner()
        r = ErrorAnalyser(http).analyse(args.error)
        if args.output:
            export_report(r, "error", output_path=args.output)
        ran = True

    if getattr(args, "headers", None):
        banner()
        r = HeaderScanner(http).scan(args.headers)
        print_findings_summary(r["findings"])
        if args.output:
            export_report(r, "headers", output_path=args.output)
        ran = True

    if args.batch:
        banner()
        results = BatchScanner(http).scan(args.batch)
        if args.output:
            export_report({"targets": results}, "batch",
                          output_path=args.output)
        ran = True

    if not ran:
        main_menu(proxy=args.proxy)

