"""Method1 G4 — RECONSTRUCTED prompt, run with the shared model on HC48.

    python methods/m1_prompt_engineering/run_method1_g4r.py          # resume
    python methods/m1_prompt_engineering/run_method1_g4r.py --new    # start over

The prompt team's renderer (promptbench) is not in this repository, so this file
re-authors G4 from its registry spec (gpt_handoff_20261124/04_prompts_schemas_and_docs):
  role=expert_target, task_style=analysis, review_style=structured (R2),
  additions=[evidence, guards, assumptions], output = verdict-last JSON schema
  with VULNERABLE / NOT_VULNERABLE / UNKNOWN.
The wording is ours, so results are labelled "G4R" (reconstructed) and must not be
reported as the kit's G4. G4R is the M1 condition of the shared comparison table
(issue #2); the kit adapter path (run_method1.py) is deprecated.

Writes results/m1_prompt_engineering/m1_G4R_result.csv. UNKNOWN and invalid output
stay unresolved (empty pred); they are never converted to Safe.
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from sta_common import config, load_dataset, read_csv, write_csv  # noqa: E402
from sta_common.llm import LLMCallError, call_llm  # noqa: E402

P = "M1_G4R"
RESULT = config.RESULTS_DIR / "m1_prompt_engineering" / "m1_G4R_result.csv"
PROMPT_ID = "G4R-v1 (reconstructed from registry spec)"
KEEP = ["case_id", "cwe", "cwe_name", "language", "filename", "difficulty", "ground_truth", "source_sha256"]
CONTEXT = ("Use the supplied source and ordinary language and library semantics. "
           "No additional caller or environment facts are provided.")

PROMPT = """You are a software security expert specializing in {cwe} ({cwe_name}).

Task: analyze the {language} code below and decide whether it contains {cwe} ({cwe_name}).
Only {cwe} is in scope; do not report other weakness types.

Analysis context: {context}

Review the code in a structured way:
1. Identify where external or untrusted data enters (parameters, user input, environment, files, network).
2. Locate the operations relevant to {cwe}.
3. Trace whether data from step 1 can reach those operations, and under which conditions.
4. Decide.

Evidence rules:
- Every claim must cite lines that exist in the code below. line_start/line_end use the line numbers shown in the left margin; snippet must be copied exactly from those lines (without the margin).
- Do not mention functions, variables, lines or attack paths that are not in the code.

Guard rules:
- Look for checks, bounds, NULL checks, escaping, parameter binding, canonicalization, or ordering that could prevent {cwe}.
- For each, decide whether it actually covers the data and path that reach the operation. A check that exists but does not cover that data is not a defense, and the mere presence of a validation function does not prove safety.
- Consider counter-evidence against your own conclusion before deciding.

Assumption rules:
- Separate facts visible in the code from assumptions about callers, inputs or the environment, and list the assumptions.
- If the verdict depends on missing external context that the code does not determine, answer UNKNOWN.

Return only one JSON object with these fields, in this order:
{{"rationale": "short explanation grounded in the code",
  "evidence": [{{"line_start": 0, "line_end": 0, "snippet": "exact code", "symbol": "name or null", "claim": "what this shows"}}],
  "assumptions": ["..."],
  "target_cwe": "{cwe}",
  "verdict": "VULNERABLE or NOT_VULNERABLE or UNKNOWN"}}

Code ({language}, line numbers in the left margin are not part of the code):
{numbered_code}
"""


def number_lines(code):
    lines = code.replace("\r\n", "\n").split("\n")
    w = len(str(len(lines)))
    return "\n".join(f"{i:>{w}} | {ln}" for i, ln in enumerate(lines, 1))


def build_prompt(d):
    return PROMPT.format(cwe=d["cwe"], cwe_name=d["cwe_name"], language=d["language"],
                         context=CONTEXT, numbered_code=number_lines(d["code"]))


def parse(raw, code, cwe):
    """-> (verdict, flags) or raise ValueError. Citation problems are flagged, verdict kept."""
    text = raw.strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("not a JSON object")
    verdict = obj.get("verdict")
    if verdict not in {"VULNERABLE", "NOT_VULNERABLE", "UNKNOWN"}:
        raise ValueError(f"invalid verdict {verdict!r}")
    flags = []
    if str(obj.get("target_cwe", "")).upper() != cwe.upper():
        flags.append("target_cwe_mismatch")
    lines = code.replace("\r\n", "\n").split("\n")
    evidence = obj.get("evidence") if isinstance(obj.get("evidence"), list) else []
    if verdict == "VULNERABLE" and not evidence:
        flags.append("missing_evidence")
    for i, e in enumerate(evidence):
        try:
            a, b = int(e["line_start"]), int(e["line_end"])
        except (KeyError, TypeError, ValueError):
            flags.append(f"e{i}:bad_lines")
            continue
        if not (1 <= a <= b <= len(lines)):
            flags.append(f"e{i}:line_out_of_range")
            continue
        span = "\n".join(lines[a - 1:b])
        # Ignore whitespace and backslashes: JSON turns a source "\\n" into a real newline.
        norm = lambda s: re.sub(r"[\s\\]+", "", str(s))  # noqa: E731
        snip = norm(e.get("snippet", ""))
        if snip not in norm(span):
            # Inexact copy (e.g. a dropped parenthesis) is not proof of a hallucination.
            flags.append(f"e{i}:snippet_not_at_lines" if snip in norm(code)
                         else f"e{i}:snippet_inexact")
    return verdict, flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--new", action="store_true")
    run(P, RESULT, PROMPT_ID, build_prompt, new=ap.parse_args().new)


def run(P, RESULT, PROMPT_ID, build_prompt, new=False):
    """Shared loop for the verdict-last M1 runners (G4R here, S1R in run_method1_s1r.py)."""
    OUT = [f"{P}_status", f"{P}_pred", f"{P}_verdict", f"{P}_evidence_flags", f"{P}_reply",
           f"{P}_model", f"{P}_prompt_id", f"{P}_error"]
    saved = {} if new or not RESULT.is_file() else {r["case_id"]: r for r in read_csv(RESULT)}
    rows = []
    for d in load_dataset():
        row = {k: d[k] for k in KEEP}
        prev = saved.get(d["case_id"])
        if prev and prev[f"{P}_status"] in {"OK", "UNKNOWN", "FORMAT_ERROR"} \
                and prev[f"{P}_model"] == config.MODEL and prev[f"{P}_prompt_id"] == PROMPT_ID:
            row.update({k: prev[k] for k in OUT})
        else:
            row.update(dict.fromkeys(OUT, ""), **{f"{P}_status": "PENDING"})
        rows.append((d, row))
    fields = KEEP + OUT

    def save():
        write_csv(RESULT, [r for _, r in rows], fields)

    save()
    for d, row in rows:
        if row[f"{P}_status"] not in {"PENDING", "API_ERROR"}:
            continue
        prompt = build_prompt(d)
        try:
            raw, verdict, flags, error = "", None, [], ""
            for attempt in range(2):
                raw = call_llm(prompt if attempt == 0 else
                               prompt + "\nIMPORTANT: return only the JSON object described above.",
                               json_mode=True)
                try:
                    verdict, flags = parse(raw, d["code"], d["cwe"])
                    break
                except (ValueError, json.JSONDecodeError) as exc:
                    error = f"{type(exc).__name__}: {exc}"
        except LLMCallError as exc:
            row.update({f"{P}_status": "API_ERROR", f"{P}_error": str(exc)})
            save()
            print(f"{d['case_id']}: {exc} -> saved; re-run later to resume.")
            if exc.fatal:
                break
            continue
        status = "FORMAT_ERROR" if verdict is None else "UNKNOWN" if verdict == "UNKNOWN" else "OK"
        row.update({f"{P}_status": status,
                    f"{P}_pred": {"VULNERABLE": "True", "NOT_VULNERABLE": "False"}.get(verdict, ""),
                    f"{P}_verdict": verdict or "", f"{P}_evidence_flags": ";".join(flags),
                    f"{P}_reply": raw, f"{P}_model": config.MODEL, f"{P}_prompt_id": PROMPT_ID,
                    f"{P}_error": "" if verdict else error})
        save()
        print(f"{d['case_id']} {status:12} gt={d['ground_truth']!s:5} pred={row[f'{P}_pred']:5} {';'.join(flags)}")
    done = sum(r[f"{P}_status"] not in {"PENDING", "API_ERROR"} for _, r in rows)
    print(f"done {done}/48 -> {RESULT}")


if __name__ == "__main__":
    main()
