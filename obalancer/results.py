from __future__ import annotations

from typing import Any, Dict

from .identity import DEV, SITE, TOOL_NAME, VERSION

def _empty_results() -> Dict[str, Any]:
    return {
        "meta": {
            "tool":      TOOL_NAME,
            "version":   VERSION,
            "developer": DEV,
            "website":   SITE,
        },
        "target":           "",
        "timestamp":        "",
        "duration_sec":     0.0,
        "dns": {
            "lb_detected":  False,
            "lb_type":      "",
            "ipv4":         [],
            "ipv6":         [],
            "cname":        [],
            "ttl_values":   [],
            "per_resolver": {},
        },
        "http": {
            "lb_detected":  False,
            "lb_type":      "",
            "url":          "",
            "server_headers":  [],
            "via_headers":     [],
            "x_cache":         [],
            "cf_rays":         [],
            "etags":           [],
            "cookies":         [],
            "avg_rtt_ms":      0.0,
            "rtt_variance_ms": 0.0,
            "status_codes":    [],
        },
        "cdn":              [],
        "cdn_evidence":     {},
        "waf":              "",
        "waf_evidence":     {},
        "tls": {
            "enabled":      False,
            "version":      "",
            "cipher":       "",
            "cert_cn":      "",
            "cert_san":     [],
            "cert_issuer":  "",
            "cert_expiry":  "",
            "cert_expired": False,
            "hsts":         False,
        },
        "geoip":            [],
        "errors":           [],
        "warnings":         [],
        "score": {
            "value": 0,
            "label": "",
            "factors": [],
        },
        "ns":               [],
    }
