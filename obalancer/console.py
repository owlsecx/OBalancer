from __future__ import annotations

import threading

from .colours import BD, CY, DM, GR, OR, R, RD, WH, YL, c

_log_lock = threading.Lock()

def _safe_print(line: str) -> None:
    with _log_lock:
        print(line)

def log_info(msg: str)       -> None: _safe_print(f"  {GR}[+]{R} {msg}")
def log_warn(msg: str)       -> None: _safe_print(f"  {YL}[!]{R} {msg}")
def log_err(msg: str)        -> None: _safe_print(f"  {RD}[✗]{R} {msg}")
def log_dim(msg: str)        -> None: _safe_print(f"  {DM}[*] {msg}{R}")
def log_find(k: str, v: str) -> None: _safe_print(f"  {CY}  ├─ {k}:{R}  {WH}{v}{R}")
def log_find_last(k: str, v: str) -> None: _safe_print(f"  {CY}  └─ {k}:{R}  {WH}{v}{R}")
def log_sec(title: str)      -> None: _safe_print(f"\n  {YL}{BD}{title}{R}")
def log_ok(msg: str)         -> None: _safe_print(f"  {GR}[✔]{R} {msg}")
def log_detect(msg: str)     -> None: _safe_print(f"  {OR}{BD}[★]{R} {msg}")

def prompt(msg: str, default: str = "") -> str:
    dflt = f" [{c(DM, default)}]" if default else ""
    try:
        val = input(f"  {YL}[>>]{R} {msg}{dflt}: ").strip()
        return val if val else default
    except KeyboardInterrupt:
        print()
        return default
