"""Shared baseline: the frozen 48 reports and the prompt that produced them.

Methods should READ the frozen baseline (load_baseline) rather than regenerate
it, so every method starts from the identical first-pass report.
"""
import re

from . import config
from .data import read_csv


def parse_prediction(response_text: str):
    """First-line verdict only: True (Vulnerable), False (Safe), None (unreadable)."""
    if not isinstance(response_text, str):
        return None
    for line in response_text.strip().splitlines():
        line = line.replace("*", "").replace("`", "").replace("#", "").strip()
        if not line:
            continue
        m = re.match(r"^(?:final\s+)?(?:verdict|answer)?\s*[:\-]?\s*(not\s+vulnerable|vulnerable|safe)\b", line, re.I)
        return m.group(1).lower() == "vulnerable" if m else None
    return None


def run_baseline(code: str, cwe: str = None, lang: str = None):
    """Regenerate a baseline report (only for new data; not for the HC48 runs)."""
    from .llm import call_llm
    reply = call_llm(config.BASELINE_PROMPT.format(code=code))
    return parse_prediction(reply), reply


def load_baseline(path=None):
    """Rows of the frozen baseline, keyed by case_id, with Baseline_pred as bool."""
    rows = read_csv(path or config.BASELINE_CSV)
    out = {}
    for r in rows:
        if r["Baseline_status"] != "OK":
            raise ValueError(f"{r['case_id']}: baseline status {r['Baseline_status']}")
        r["Baseline_pred"] = {"true": True, "false": False}[r["Baseline_pred"].strip().lower()]
        out[r["case_id"]] = r
    return out
