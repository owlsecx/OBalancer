from __future__ import annotations

import argparse

from .identity import TOOL_NAME, VERSION

def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="OBalancer — Load Balancing & Infrastructure Detector (OWL)",
    )
    p.add_argument("--version", "-V", action="version",
                   version=f"{TOOL_NAME} v{VERSION}")
    return p.parse_args(argv)
