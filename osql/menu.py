from __future__ import annotations

import sys

from . import logger
from . import session
from .ui import C, color
from .banner import banner, disclaimer, show_help
from .helpers import clear, pause, safe_input
from .report import export_report
from .modules import (
    module_batch,
    module_blind,
    module_error,
    module_form,
    module_headers,
    module_url,
)

# ═══════════════════════════════════════════════════════════════
#   MAIN MENU
# ═══════════════════════════════════════════════════════════════

def main_menu(proxy: str = ""):
    while True:
        clear()
        banner()
        disclaimer()

        items = [
            ("1", "URL Scanner     ", "Test GET parameters for SQL injection",   C.GREEN),
            ("2", "Form Scanner    ", "Detect & test HTML form fields (POST)",   C.GREEN),
            ("3", "Blind SQLi      ", "Boolean & time-based blind detection",    C.GREEN),
            ("4", "Error Analyser  ", "DB fingerprinting from error messages",   C.GREEN),
            ("5", "Batch Scanner   ", "Test multiple targets from a file",       C.GREEN),
            ("6", "Header Injector ", "Inject payloads via HTTP headers",        C.GREEN),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) + " " +
                  color("─ " + desc, C.DIM))
        print()
        print(color("  [H]", C.YELLOW) + color("  Help            ", C.WHITE) +
              color("─ Usage & payload reference", C.DIM))
        print(color("  [E]", C.YELLOW) + color("  Export Session  ", C.WHITE) +
              color(f"─ {len(session._session)} scan(s) done", C.DIM))
        if proxy:
            print(color("  [P]", C.BLUE) + color("  Proxy           ", C.WHITE) +
                  color(f"─ {proxy}", C.DIM))
        print(color("  [0]", C.RED) + color("  Exit", C.WHITE))
        print()
        print(color("─" * 62, C.CYAN))

        choice = safe_input(color("\n  [»] Select option: ", C.CYAN)).upper()

        if choice == "0":
            print(color("\n  [✔] Goodbye! — owlsec.org\n", C.GREEN))
            logger._logger.close()
            sys.exit(0)
        elif choice == "H":
            clear(); banner(); show_help(); pause()
        elif choice == "1":
            module_url(proxy=proxy);     pause()
        elif choice == "2":
            module_form(proxy=proxy);    pause()
        elif choice == "3":
            module_blind(proxy=proxy);   pause()
        elif choice == "4":
            module_error(proxy=proxy);   pause()
        elif choice == "5":
            module_batch(proxy=proxy);   pause()
        elif choice == "6":
            module_headers(proxy=proxy); pause()
        elif choice == "E":
            if session._session:
                export_report(session._session, "session", output_path=session._output_path)
            else:
                print(color("  [!] No scans done yet.", C.YELLOW))
            pause()
        else:
            print(color("  [✘] Invalid option. Type H for help.", C.RED))
            pause()


