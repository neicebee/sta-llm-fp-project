"""Method1 S1 ablation — RECONSTRUCTED, same verdict-last JSON as G4R (issue #2).

    python methods/m1_prompt_engineering/run_method1_s1r.py          # resume
    python methods/m1_prompt_engineering/run_method1_s1r.py --new    # start over

S1 in the kit registry: role=none, task_style=question, review_style=direct,
additions=[] — a direct question about the target CWE with the common JSON output
(evidence fields, UNKNOWN allowed). Everything G4R adds on top is removed here:
expert role, the 4-step structured review, and the evidence/guard/assumption rules.
Output format, line numbering, parser and run loop are shared with G4R, so

    Baseline -> S1R : naming the target CWE (+ JSON verdict-last output)
    S1R -> G4R      : role + structured review + evidence/guard/assumption rules

Writes results/m1_prompt_engineering/m1_S1R_result.csv.
"""
import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1]))

from sta_common import config  # noqa: E402
from run_method1_g4r import number_lines, run  # noqa: E402

P = "M1_S1R"
RESULT = config.RESULTS_DIR / "m1_prompt_engineering" / "m1_S1R_result.csv"
PROMPT_ID = "S1R-v1 (reconstructed from registry spec)"

PROMPT = """Does the following {language} code contain {cwe} ({cwe_name})?

Return only one JSON object with these fields, in this order:
{{"rationale": "short explanation",
  "evidence": [{{"line_start": 0, "line_end": 0, "snippet": "exact code", "symbol": "name or null", "claim": "what this shows"}}],
  "assumptions": ["..."],
  "target_cwe": "{cwe}",
  "verdict": "VULNERABLE or NOT_VULNERABLE or UNKNOWN"}}
line_start/line_end use the line numbers in the left margin. Answer UNKNOWN if it cannot be decided.

Code ({language}, line numbers in the left margin are not part of the code):
{numbered_code}
"""


def build_prompt(d):
    return PROMPT.format(cwe=d["cwe"], cwe_name=d["cwe_name"], language=d["language"],
                         numbered_code=number_lines(d["code"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--new", action="store_true")
    run(P, RESULT, PROMPT_ID, build_prompt, new=ap.parse_args().new)


if __name__ == "__main__":
    main()
