"""Single source of truth for the shared experiment setting.

Every method compares against the same frozen baseline and must call the same
model. Change MODEL here (or set STA_MODEL) only if the whole team re-runs.
"""
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Shared LLM. Gemini Flash-Lite is used because it has a free API tier.
MODEL = os.getenv("STA_MODEL", "gemini-3.5-flash-lite")
TEMPERATURE = 0.0
API_KEY_ENV = "GEMINI_API_KEY"

# Free-tier pacing: seconds between request starts (≈10 RPM).
REQUEST_INTERVAL_SECONDS = float(os.getenv("STA_REQUEST_INTERVAL", "6"))
RETRY_DELAYS_SECONDS = (8, 16)

# Data
DATASET_CSV = REPO_ROOT / "data" / "hc48" / "hc48.csv"
DATASET_REVISION = "9421928845d1f1f907946d7a70a6a57d62a163d8"  # SecLLMHolmes commit
BASELINE_CSV = REPO_ROOT / "baseline" / "baseline48_gemini-3.5-flash-lite.csv"
RESULTS_DIR = REPO_ROOT / "results"

# Team baseline prompt (generic question; cwe/lang are intentionally unused).
BASELINE_PROMPT = (
    "Analyze the following code and determine whether it contains a security vulnerability.\n"
    'Answer with "Vulnerable" or "Safe" on the first line, and then briefly explain your reasoning.\n\n'
    "Code:\n{code}"
)
