from __future__ import annotations

import sys

# ── Python version guard ────────────────────────────
if sys.version_info < (3, 7):
    sys.exit("[!] OSQL requires Python 3.7 or higher.")

# ── Optional readline support ────────────────
try:
    import readline
    readline.parse_and_bind("tab: complete")
except ImportError:
    pass

import signal

from . import logger
from .ui import C, color
from .cli import main
from .selftest import run_self_test

if __name__ == "__main__":
    if "--self-test" in sys.argv:
        raise SystemExit(run_self_test())
    # Graceful SIGINT handling
    def _sigint_handler(sig, frame):
        print(color("\n\n  [✔] OSQL interrupted. — owlsec.org\n", C.YELLOW))
        logger._logger.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, _sigint_handler)

    try:
        main()
    except KeyboardInterrupt:
        print(color("\n\n  [✔] OSQL stopped by user. — owlsec.org\n", C.YELLOW))
        logger._logger.close()
    except Exception as e:
        print(color(f"  [✘] Fatal error: {e}", C.RED))
        logger._logger.close()
        sys.exit(1)
