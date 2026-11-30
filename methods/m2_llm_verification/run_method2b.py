"""Method2b — target-CWE report re-verification (issue #3), shared model + frozen baseline.

    python methods/m2_llm_verification/run_method2b.py          # resume
    python methods/m2_llm_verification/run_method2b.py --new    # start over

Changes from Method2 (Method2.ipynb, kept as is), each aimed at a failure seen in
docs/CASE_STUDIES.md:
  1. The target CWE is given; defects of other types are recorded in
     out_of_scope_issues and must not drive the verdict (M2 new FPs case-24/34/41).
  2. The first-pass report is treated as unverified in BOTH directions (M2 only
     ever moved toward VULNERABLE).
  3. Claim-by-claim check, including whether a guard actually covers the path.
  4. Verdict is the LAST JSON field (M3 shows verdict-first contradictions).
  5. All 48 cases are re-verified, including baseline-Safe ones (missed XSS).
The prompt was written once from these principles, not tuned on the labels.

Writes results/m2_llm_verification/m2b_result.csv. UNKNOWN / invalid output stay
unresolved (empty pred); they are never converted to Safe.
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from sta_common import config, load_baseline, read_csv, write_csv  # noqa: E402
from sta_common.llm import LLMCallError, call_llm  # noqa: E402

P = "Method2b"
RESULT = config.RESULTS_DIR / "m2_llm_verification" / "m2b_result.csv"
PROMPT_ID = "M2b-v1"
KEEP = ["case_id", "cwe", "cwe_name", "language", "filename", "difficulty", "ground_truth",
        "source_sha256", "Baseline_pred"]
OUT = [f"{P}_status", f"{P}_pred", f"{P}_verdict", f"{P}_claims", f"{P}_out_of_scope",
       f"{P}_consistency", f"{P}_reply", f"{P}_model", f"{P}_prompt_id", f"{P}_error"]

PROMPT = """You are a security reviewer re-verifying another reviewer's report.

Target weakness: {cwe} ({cwe_name}). Language: {language}.
Only {cwe} is in scope. Any other defect (crash, other CWE, style, missing feature) must be
listed in "out_of_scope_issues" and must NOT affect the verdict.

The first-pass report below is UNVERIFIED. Its conclusion may be wrong in either direction:
it may claim a vulnerability that the code prevents, or miss one that exists. Judge from the
code, not from the report's confidence.

Procedure:
1. List each concrete {cwe} claim the report makes. If the report says the code is safe, or its
   claims are about other weakness types, also check the code yourself for {cwe} and add
   your own claim.
2. For each claim decide, using the code only:
   - SUPPORTED: untrusted data can reach the dangerous operation and no check on that path
     prevents {cwe}.
   - UNSUPPORTED: the code contradicts the claim, or a check/escape/bound/NULL test/parameter
     binding/correct ordering actually covers the data and path that reach the operation.
     A check that exists but does not cover that path does not make a claim UNSUPPORTED.
   - UNVERIFIABLE: it depends on context the code does not determine.
   Cite line numbers from the left margin.
3. Verdict:
   - VULNERABLE if at least one {cwe} claim is SUPPORTED;
   - NOT_VULNERABLE if every {cwe} claim is UNSUPPORTED;
   - UNKNOWN otherwise.

Return only one JSON object, fields in this order:
{{"claims": [{{"claim": "...", "lines": "e.g. 12-14", "status": "SUPPORTED|UNSUPPORTED|UNVERIFIABLE", "reason": "..."}}],
  "out_of_scope_issues": ["..."],
  "rationale": "2-3 sentences",
  "verdict": "VULNERABLE|NOT_VULNERABLE|UNKNOWN"}}

=== Source code (line numbers in the left margin are not part of the code) ===
{numbered_code}

=== First-pass report (unverified; it saw the code without line numbers) ===
{report}
"""


def number_lines(code):
    lines = code.replace("\r\n", "\n").split("\n")
    w = len(str(len(lines)))
    return "\n".join(f"{i:>{w}} | {ln}" for i, ln in enumerate(lines, 1))


def parse(raw):
    """-> (verdict, claim counts, out-of-scope list, consistency) or raise ValueError."""
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip())
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("not a JSON object")
    verdict = obj.get("verdict")
    if verdict not in {"VULNERABLE", "NOT_VULNERABLE", "UNKNOWN"}:
        raise ValueError(f"invalid verdict {verdict!r}")
    counts = {"SUPPORTED": 0, "UNSUPPORTED": 0, "UNVERIFIABLE": 0}
    for c in obj.get("claims") or []:
        s = str(c.get("status", "")).upper() if isinstance(c, dict) else ""
        if s in counts:
            counts[s] += 1
    oos = obj.get("out_of_scope_issues") or []
    # The verdict is kept as returned; a mismatch with the stated rule is only flagged.
    expected = ("VULNERABLE" if counts["SUPPORTED"] else
                "NOT_VULNERABLE" if counts["UNSUPPORTED"] and not counts["UNVERIFIABLE"] else "UNKNOWN")
    consistency = "consistent" if verdict == expected else f"rule_expects_{expected}"
    return verdict, counts, oos, consistency


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--new", action="store_true")
    args = ap.parse_args()

    baseline = load_baseline()
    saved = {} if args.new or not RESULT.is_file() else {r["case_id"]: r for r in read_csv(RESULT)}
    rows = []
    for case_id, b in sorted(baseline.items()):
        row = {k: b[k] for k in KEEP}
        prev = saved.get(case_id)
        if prev and prev[f"{P}_status"] in {"OK", "UNKNOWN", "FORMAT_ERROR"} \
                and prev[f"{P}_model"] == config.MODEL and prev[f"{P}_prompt_id"] == PROMPT_ID:
            row.update({k: prev[k] for k in OUT})
        else:
            row.update(dict.fromkeys(OUT, ""), **{f"{P}_status": "PENDING"})
        rows.append((b, row))
    fields = KEEP + OUT

    def save():
        write_csv(RESULT, [r for _, r in rows], fields)

    save()
    for b, row in rows:
        if row[f"{P}_status"] not in {"PENDING", "API_ERROR"}:
            continue
        prompt = PROMPT.format(cwe=b["cwe"], cwe_name=b["cwe_name"], language=b["language"],
                               numbered_code=number_lines(b["code"]), report=b["Baseline_reply"].strip())
        try:
            raw, parsed, error = "", None, ""
            for attempt in range(2):
                raw = call_llm(prompt if attempt == 0 else
                               prompt + "\nIMPORTANT: return only the JSON object described above.",
                               json_mode=True)
                try:
                    parsed = parse(raw)
                    break
                except (ValueError, json.JSONDecodeError) as exc:
                    error = f"{type(exc).__name__}: {exc}"
        except LLMCallError as exc:
            row.update({f"{P}_status": "API_ERROR", f"{P}_error": str(exc)})
            save()
            print(f"{b['case_id']}: {exc} -> saved; re-run later to resume.")
            if exc.fatal:
                break
            continue
        if parsed is None:
            row.update({f"{P}_status": "FORMAT_ERROR", f"{P}_pred": "", f"{P}_reply": raw,
                        f"{P}_model": config.MODEL, f"{P}_prompt_id": PROMPT_ID, f"{P}_error": error})
        else:
            verdict, counts, oos, consistency = parsed
            row.update({f"{P}_status": "UNKNOWN" if verdict == "UNKNOWN" else "OK",
                        f"{P}_pred": {"VULNERABLE": "True", "NOT_VULNERABLE": "False"}.get(verdict, ""),
                        f"{P}_verdict": verdict, f"{P}_claims": json.dumps(counts),
                        f"{P}_out_of_scope": json.dumps(oos, ensure_ascii=False),
                        f"{P}_consistency": consistency, f"{P}_reply": raw,
                        f"{P}_model": config.MODEL, f"{P}_prompt_id": PROMPT_ID, f"{P}_error": ""})
        save()
        print(f"{b['case_id']} {row[f'{P}_status']:12} gt={b['ground_truth']:5} base={b['Baseline_pred']!s:5} "
              f"pred={row[f'{P}_pred']:5} {row[f'{P}_consistency']}")
    done = sum(r[f"{P}_status"] not in {"PENDING", "API_ERROR"} for _, r in rows)
    print(f"done {done}/48 -> {RESULT}")


if __name__ == "__main__":
    main()
