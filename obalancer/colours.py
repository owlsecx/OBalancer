from __future__ import annotations

import sys
from typing import Any

def _supports_color() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

_USE_COLOR = _supports_color()

def _ansi(code: str, txt: str) -> str:
    return f"\033[{code}m{txt}\033[0m" if _USE_COLOR else txt

R  = "\033[0m"  if _USE_COLOR else ""
CY = "\033[96m" if _USE_COLOR else ""
MG = "\033[95m" if _USE_COLOR else ""
GR = "\033[92m" if _USE_COLOR else ""
RD = "\033[91m" if _USE_COLOR else ""
YL = "\033[93m" if _USE_COLOR else ""
OR = "\033[38;5;214m" if _USE_COLOR else ""
DM = "\033[2m"  if _USE_COLOR else ""
BD = "\033[1m"  if _USE_COLOR else ""
WH = "\033[97m" if _USE_COLOR else ""
BL = "\033[94m" if _USE_COLOR else ""

SEP   = f"{CY}" + "─" * 64 + f"{R}"
SEP2  = f"{DM}" + "╌" * 64 + f"{R}"

def c(col: str, txt: Any) -> str:
    return f"{col}{txt}{R}" if _USE_COLOR else str(txt)
