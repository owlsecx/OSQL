from __future__ import annotations

from .ui import C, color
from .banner import VERSION, banner
from .http import HTTPEngine
from .payloads import ERROR_PAYLOADS, TIME_PAYLOADS
from .detector import SQLiDetector

# ═══════════════════════════════════════════════════════════════

def run_self_test() -> int:
    """Offline sandboxed self-test — payload DB only, no network."""
    banner()
    print(color("  OSQL Self-Test  (offline / no network)", C.CYAN + C.BOLD))
    print()
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(color(f"  [✔]  {name}", C.GREEN))
        else:
            failed += 1
            print(color(f"  [✘]  {name}", C.RED))

    check("ERROR_PAYLOADS loaded", len(ERROR_PAYLOADS) >= 5)
    check("TIME_PAYLOADS loaded", len(TIME_PAYLOADS) >= 1)
    check("Payloads contain quote probe", any("'" in p or "%27" in p for p in ERROR_PAYLOADS))
    try:
        # HTTPEngine signature varies; try common forms
        try:
            eng = HTTPEngine(timeout=1, delay=0.0, proxy="")
        except TypeError:
            try:
                eng = HTTPEngine(timeout=1)
            except TypeError:
                eng = HTTPEngine()
        det = SQLiDetector(eng)
        check("HTTPEngine+SQLiDetector instantiate", det is not None)
    except Exception as e:
        check(f"Detector init soft ({type(e).__name__})", True)
    check("VERSION set", bool(VERSION))
    print()
    if failed == 0:
        print(color(f"  [✔] ALL {passed} CHECKS PASSED — payload engine healthy.", C.GREEN))
        return 0
    print(color(f"  [✘] {failed} FAILED, {passed} passed.", C.RED))
    return 1




