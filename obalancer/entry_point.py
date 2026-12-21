from __future__ import annotations

import os
import signal
import sys
import time
from typing import List

from .cli import parse_args
from .colours import DM, R, SEP, c
from .config import _load_config, clamp_settings
from .console import log_err, log_ok, log_sec, log_warn, prompt
from .deps import DNS_OK, REQ_OK
from .detector import detector
from .menu import MODULE_MAP, _status_line
from .ui_text import BANNER, HELP_BOX, MENU_BOX

def main(argv=None) -> None:
    parse_args(argv)
    _load_config()
    clamp_settings()

    def _sig(s, f):
        print()
        log_warn("Interrupted — returning to menu.")
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _sig)

    missing: List[str] = []
    if not DNS_OK:
        missing.append("dnspython")
    if not REQ_OK:
        missing.append("requests")

    if missing:
        os.system("clear" if sys.stdout.isatty() else "true")
        print(BANNER)
        for pkg in missing:
            log_warn(f"'{pkg}' not installed.  Run:  pip install {pkg}")
        if "requests" in missing:
            log_err("'requests' is required for most modules.")
            sys.exit(1)
        try:
            input(f"\n  {DM}Press Enter to continue …{R}")
        except (EOFError, KeyboardInterrupt):
            pass

    while True:
        os.system("clear" if sys.stdout.isatty() else "true")
        print(BANNER)
        print(MENU_BOX)
        print(f"  {c(DM, _status_line())}\n")

        try:
            choice = prompt("Select module").upper()
        except KeyboardInterrupt:
            continue
        except EOFError:
            print()
            detector._close_session()
            log_ok("Goodbye.")
            sys.exit(0)

        if choice == "0":
            detector._close_session()
            log_ok("Goodbye.")
            sys.exit(0)

        elif choice == "H":
            os.system("clear" if sys.stdout.isatty() else "true")
            print(BANNER)
            print(HELP_BOX)
            try:
                input(f"\n  {DM}Press Enter to continue …{R}")
            except (EOFError, KeyboardInterrupt):
                pass

        elif choice in MODULE_MAP:
            os.system("clear" if sys.stdout.isatty() else "true")
            print(BANNER)
            label, fn = MODULE_MAP[choice]
            log_sec(label.upper())
            print(SEP)
            try:
                fn()
            except KeyboardInterrupt:
                print()
                log_warn("Module interrupted.")
            except EOFError:
                print()
                detector._close_session()
                log_ok("Goodbye.")
                sys.exit(0)
            except Exception as e:
                log_err(f"Unexpected error: {e}")
                import traceback
                traceback.print_exc()
            try:
                input(f"\n  {DM}Press Enter to return to menu …{R}")
            except (EOFError, KeyboardInterrupt):
                pass

        else:
            log_err(f"Unknown option: '{choice}'")
            time.sleep(0.8)
