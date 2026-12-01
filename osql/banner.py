from __future__ import annotations

from .ui import C, color

# ═══════════════════════════════════════════════════════════════
#   BANNER & UI
# ═══════════════════════════════════════════════════════════════

VERSION = "1.0.1"

def banner():
    print(color(r"""
   ██████╗ ███████╗ ██████╗ ██╗
  ██╔═══██╗██╔════╝██╔═══██╗██║
  ██║   ██║███████╗██║   ██║██║
  ██║   ██║╚════██║██║▄▄ ██║██║
  ╚██████╔╝███████║╚██████╔╝███████╗
   ╚═════╝ ╚══════╝ ╚══▀▀═╝ ╚══════╝
""", C.CYAN))
    print(color(f"        SQL Injection Scanner  v{VERSION}", C.MAGENTA))
    print(color("   GET | POST | Blind | Error-based | Batch | WAF", C.WHITE))
    print()
    print(color("  Author  : ", C.DIM + C.WHITE) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM + C.WHITE) + color("owlsec.org", C.CYAN))
    print(color("─" * 62, C.CYAN))
    print()

def disclaimer():
    print(color("  ╔" + "═" * 58 + "╗", C.YELLOW))
    print(color("  ║", C.YELLOW) +
          color("  [!] FOR AUTHORIZED SECURITY TESTING ONLY          ", C.BOLD + C.YELLOW) +
          color("  ║", C.YELLOW))
    print(color("  ║", C.YELLOW) +
          color("  Use only on systems you own or have written consent", C.WHITE) +
          color("  ║", C.YELLOW))
    print(color("  ╚" + "═" * 58 + "╝", C.YELLOW))
    print()

def show_help():
    print()
    print(color("╔" + "═" * 60 + "╗", C.CYAN))
    print(color("║", C.CYAN) +
          color("               OSQL — Help & Usage                   ", C.BOLD + C.WHITE) +
          color("║", C.CYAN))
    print(color("╠" + "═" * 60 + "╣", C.CYAN))
    help_sections = [
        ("DESCRIPTION", [
            "OSQL scans web applications for SQL injection",
            "vulnerabilities using multiple detection techniques:",
            "error-based, boolean-blind, and time-based blind.",
        ]),
        ("MENU OPTIONS", [
            "[1]  URL Scanner     — Test GET parameters for SQLi",
            "[2]  Form Scanner    — Detect & test POST HTML forms",
            "[3]  Blind SQLi      — Boolean & time-based detection",
            "[4]  Error Analyser  — DB error fingerprinting",
            "[5]  Batch Scanner   — Test multiple URLs from file",
            "[6]  Header Scanner  — Inject via HTTP headers",
            "[H]  Help            — This help page",
            "[0]  Exit            — Quit OSQL",
        ]),
        ("URL SCANNER", [
            "Parses all GET parameters from the URL.",
            "Injects each parameter with SQLi payloads.",
            "Tests: error-based, union-based, stacked queries.",
            "Detects database type from error messages.",
        ]),
        ("FORM SCANNER", [
            "Fetches the target page and parses all HTML forms.",
            "Identifies input fields and their types.",
            "Submits forms with SQLi payloads via POST.",
            "Detects errors, reflections, and anomalies.",
        ]),
        ("BLIND SQLI", [
            "Boolean-based: compares true/false responses.",
            "Time-based: detects sleep() / WAITFOR DELAY.",
            "Works when no error is visible in output.",
            "Configurable delay threshold (default 4s).",
        ]),
        ("HEADER INJECTION", [
            "Tests HTTP headers: X-Forwarded-For, Referer,",
            "User-Agent, X-Custom-IP-Authorization, etc.",
            "Useful for second-order and header-based SQLi.",
        ]),
        ("DETECTION", [
            "DB error patterns: MySQL, MSSQL, Oracle, PostgreSQL,",
            "SQLite, Sybase, DB2 — 100+ error signatures.",
            "WAF detection: Cloudflare, ModSecurity, AWS WAF,",
            "Akamai, Incapsula, F5, Barracuda, Sucuri.",
            "Response length differential analysis.",
        ]),
        ("NOTES", [
            "Always get written authorization before testing.",
            "Adjust --delay to avoid false positives.",
            "Use --cookie to test authenticated sessions.",
            "Use --proxy to route through Burp Suite.",
            "Use --log to save session activity to file.",
        ]),
    ]
    for title, lines in help_sections:
        header_line = "  ┌─ " + title
        padding = 60 - len(header_line)
        print(color("║", C.CYAN) +
              color(header_line, C.YELLOW) +
              " " * max(padding, 0) +
              color("║", C.CYAN))
        for line in lines:
            padded = "  │  " + line
            pad = 60 - len(padded)
            print(color("║", C.CYAN) +
                  color(padded, C.WHITE) +
                  " " * max(pad, 0) +
                  color("║", C.CYAN))
        print(color("║", C.CYAN) + " " * 60 + color("║", C.CYAN))
    print(color("╚" + "═" * 60 + "╝", C.CYAN))
    print()


