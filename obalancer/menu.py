from __future__ import annotations

from typing import Any, Dict, Tuple

from .actions import run_cdn, run_dns_lb, run_export_json, run_export_txt, run_full_scan, run_geoip, run_http_lb, run_scorecard, run_settings, run_tls, run_view_results, run_waf
from .config import cfg
from .detector import detector

MODULE_MAP: Dict[str, Tuple[str, Any]] = {
    "1":  ("Full Scan",      run_full_scan),
    "2":  ("DNS LB",         run_dns_lb),
    "3":  ("HTTP LB",        run_http_lb),
    "4":  ("CDN Detect",     run_cdn),
    "5":  ("WAF Detect",     run_waf),
    "6":  ("TLS Inspect",    run_tls),
    "7":  ("GeoIP",          run_geoip),
    "8":  ("View Results",   run_view_results),
    "9":  ("Export JSON",    run_export_json),
    "10": ("Export TXT",     run_export_txt),
    "11": ("Scorecard",      run_scorecard),
    "S":  ("Settings",       run_settings),
}


def _status_line() -> str:
    t  = cfg["target"] or "not set"
    line = f"Target: {t}"
    n = detector.results.get("target", "")
    if n:
        dns_r = detector.results["dns"]
        http_r = detector.results["http"]
        lb    = "LB"     if (dns_r["lb_detected"] or http_r["lb_detected"]) else "no LB"
        cdn_s = ", ".join(detector.results["cdn"]) if detector.results["cdn"] else "no CDN"
        waf_s = detector.results["waf"] or "no WAF"
        tls_s = detector.results["tls"]["version"] or "no TLS"
        line += f"   Last: {lb}  ·  {cdn_s}  ·  {waf_s}  ·  {tls_s}"
    return line
