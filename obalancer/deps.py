from __future__ import annotations

import logging

# ─── SUPPRESS NOISY WARNINGS ─────────────────────────────────
logging.getLogger("urllib3").setLevel(logging.CRITICAL)

# ─── OPTIONAL DEPS ───────────────────────────────────────────
try:
    import dns.resolver
    import dns.exception
    DNS_OK = True
except ImportError:
    DNS_OK = False

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    REQ_OK = True
except ImportError:
    REQ_OK = False
    requests = None

try:
    import OpenSSL.crypto as ossl  # optional; may fail on ABI mismatch
    OSSL_OK = True
except Exception:
    ossl = None  # type: ignore
    OSSL_OK = False

try:
    import tkinter as _tk
    from tkinter import filedialog as _fldlg
    _TK_OK = True
except ImportError:
    _TK_OK = False
    _tk = None
    _fldlg = None
