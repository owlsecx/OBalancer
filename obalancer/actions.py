from __future__ import annotations

from typing import Optional
from urllib.parse import urlparse

from .colours import BD, CY, OR, SEP, WH, YL, c
from .config import _save_config, cfg, clamp_settings, valid_hostname
from .console import log_err, log_find, log_info, log_ok, log_sec, log_warn, prompt
from .data_tables import CFG_TYPES
from .detector import detector

def _get_target(use_cfg: bool = True) -> Optional[str]:
    t = prompt("Target domain / URL", cfg["target"] if use_cfg else "")
    if not t:
        log_err("Target is required."); return None
    if t.startswith(("http://", "https://")):
        parsed = urlparse(t)
        t = parsed.netloc or parsed.path
        if "@" in t:
            t = t.split("@", 1)[-1]
        if ":" in t and not t.count(":") > 1:
            t = t.rsplit(":", 1)[0]
    t = t.lower().rstrip(".")
    if "/" in t:
        t = t.split("/", 1)[0]
    if not valid_hostname(t):
        log_err(f"Invalid hostname: {t}"); return None
    cfg["target"] = t
    return cfg["target"]


def _require_target() -> Optional[str]:
    host = _get_target()
    if not host: return None
    detector._reset(host)
    return host


# ═══════════════════════════════════════════════════════════════
#  MODULE RUNNERS
# ═══════════════════════════════════════════════════════════════

def run_full_scan() -> None:
    host = _get_target()
    if not host: return
    detector.full_scan(host)

def run_dns_lb() -> None:
    host = _require_target()
    if not host: return
    detector.detect_dns_lb(host)

def run_http_lb() -> None:
    host = _require_target()
    if not host: return
    detector.detect_http_lb(host)

def run_cdn() -> None:
    host = _require_target()
    if not host: return
    detector.detect_cdn(host)

def run_waf() -> None:
    host = _require_target()
    if not host: return
    detector.detect_waf(host)

def run_tls() -> None:
    host = _require_target()
    if not host: return
    detector.detect_tls(host)

def run_geoip() -> None:
    host = _require_target()
    if not host: return
    if not detector.results["dns"]["ipv4"]:
        detector.detect_dns_lb(host)
    detector.detect_geoip(host)

def run_view_results() -> None:
    if not detector.results["target"]:
        log_warn("No scan results yet — run a scan first."); return
    detector.print_summary()

def run_export_json() -> None:
    if not detector.results["target"]:
        log_warn("No scan results yet — run a scan first."); return
    detector.export_json()

def run_export_txt() -> None:
    if not detector.results["target"]:
        log_warn("No scan results yet — run a scan first."); return
    detector.export_txt()


def run_scorecard() -> None:
    if not detector.results["target"]:
        log_warn("No scan results yet — run a scan first."); return
    sc = detector.compute_score()
    log_sec("INFRASTRUCTURE SCORECARD")
    print(SEP)
    log_info(f"Target :  {c(CY, detector.results['target'])}")
    log_info(f"Score  :  {c(OR, str(sc['value']))}/100")
    log_info(f"Label  :  {c(YL, sc['label'])}")
    for fct in sc.get("factors") or []:
        log_find("Factor", fct)
    print(SEP)
    detector.print_summary()


def run_settings() -> None:
    log_sec("SETTINGS")
    print(SEP)

    fields = [
        ("target",             "Target domain"),
        ("timeout",            "Timeout (seconds)"),
        ("threads",            "Threads"),
        ("requests_per_check", "HTTP requests per check"),
        ("delay",              "Delay between requests (s)"),
        ("follow_redirects",   "Follow redirects (True/False)"),
        ("verify_tls",         "Verify TLS (True/False)"),
        ("waf_probes_enabled", "Active WAF probes (True/False)"),
        ("output_dir",         "Output directory"),
    ]

    print(f"\n  {c(YL+BD, 'Current settings:')}\n")
    for key, label in fields:
        print(f"  {c(CY, label):<42}  {c(WH, str(cfg[key]))}")

    print()
    edit = prompt("Edit key name [skip]").lower()
    if not edit: return

    if edit not in cfg:
        log_err(f"Unknown key: '{edit}'"); return

    val = prompt(f"New value for '{edit}'", str(cfg[edit]))
    if not val: return

    try:
        t = CFG_TYPES.get(edit)
        if edit == "waf_probes_enabled" or t is bool:
            cfg[edit] = val.strip().lower() in ("1", "true", "yes", "on")
        elif t is int:
            cfg[edit] = int(val)
        elif t is float:
            cfg[edit] = float(val)
        else:
            cfg[edit] = val
        clamp_settings()
        _save_config()
        log_ok(f"{edit}  →  {cfg[edit]}")
        detector._close_session()
    except ValueError:
        log_err("Invalid value — setting unchanged.")
