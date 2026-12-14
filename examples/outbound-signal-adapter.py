#!/usr/bin/env python3
"""
Neutral Outbound Signal Adapter Example (MIT License)

Shows how any signal-driven research or outbound tool can call geo_probe.py
to detect observable public AI-readability technical gaps on a prospect's site.
All defaults use fictional reserved domains (example.com).
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from geo_probe import inspect_site  # noqa: E402


def build_signal_record(url: str) -> dict:
    report = inspect_site(url)
    gap_codes = [g["code"] for g in report["gaps"]]
    summary = (
        f"Observed {len(gap_codes)} technical AI-readability gaps ({', '.join(gap_codes)})."
        if gap_codes
        else "No major public technical readability gaps observed."
    )
    return {
        "target_url": report["target_url"],
        "signal_triggered": report["signal_triggered"],
        "technical_readiness_score": report["technical_readiness_score"],
        "score_note": report["score_note"],
        "gap_codes": gap_codes,
        "summary": summary,
        "public_check_url": report["public_check_url"],
        "compliance_note": report["compliance_note"],
    }


if __name__ == "__main__":
    sample_url = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    print(json.dumps(build_signal_record(sample_url), indent=2, ensure_ascii=False))
