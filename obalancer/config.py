from __future__ import annotations

import ipaddress
import json
import os
import re
from typing import Any, Dict

cfg: Dict[str, Any] = {
    "target":             "",
    "timeout":            6,
    "threads":            10,
    "requests_per_check": 12,
    "delay":              0.35,
    "follow_redirects":   True,
    "verify_tls":         False,
    "ua": (
        "Mozilla/5.0 (X11; Linux x86_64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0 Safari/537.36"
    ),
    "output_dir": ".",
    "waf_probes_enabled": True,
}

CONFIG_PATH = os.path.expanduser("~/.obalancer_config.json")


def _load_config() -> None:
    if not os.path.exists(CONFIG_PATH):
        return
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for k, v in data.items():
                if k in cfg and k != "ua":
                    cfg[k] = v
    except Exception:
        pass


def _save_config() -> None:
    try:
        dump = {k: cfg[k] for k in cfg if k != "ua"}
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(dump, f, indent=2)
    except Exception:
        pass


def valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    # Allow IPv4 literal
    try:
        ipaddress.IPv4Address(host)
        return True
    except Exception:
        pass
    if host.startswith("[") and host.endswith("]"):
        return False
    label = r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    return bool(re.fullmatch(rf"(?:{label}\.)*{label}\.?", host))


def clamp_settings() -> None:
    cfg["timeout"] = max(1, min(60, int(cfg.get("timeout", 6))))
    cfg["threads"] = max(1, min(64, int(cfg.get("threads", 10))))
    cfg["requests_per_check"] = max(2, min(100, int(cfg.get("requests_per_check", 12))))
    cfg["delay"] = max(0.0, min(10.0, float(cfg.get("delay", 0.35))))
