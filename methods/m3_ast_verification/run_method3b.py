"""Run Method3b (M3 v2, AST_v2.py) on the shared frozen baseline (issue #9).

    python methods/m3_ast_verification/run_method3b.py          # resume
    python methods/m3_ast_verification/run_method3b.py --new    # start over

All 48 cases are verified (v2 can also recover baseline-Safe misses), with two
LLM stages per case: about 96 calls, more if a response needs its one retry.

AST_v2 falls back to the baseline verdict in some branches. The runner keeps that
decision logic but reports the branches where no verification happened as
unresolved instead of copying the baseline verdict:
  uncertain_keep_baseline                          -> UNKNOWN       (pred empty)
  independent_analysis_error / verification_response_error
                                                   -> FORMAT_ERROR  (pred empty)
Branches where verification ran but the evidence did not justify a flip
(partial_ast / disagreement / insufficient_*_evidence) keep the baseline verdict,
as designed. The note column records which branch was taken.

Writes results/m3_ast_verification/m3b_result.csv.
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1]), str(HERE)]

from sta_common import config, load_baseline, read_csv, write_csv  # noqa: E402
from sta_common.llm import LLMCallError  # noqa: E402

import AST_v2  # noqa: E402

P = "Method3b"
RESULT = config.RESULTS_DIR / "m3_ast_verification" / "m3b_result.csv"
VERSION = "M3-v2 (AST_v2.py, PR #8 logic)"
KEEP = ["case_id", "cwe", "cwe_name", "language", "filename", "difficulty", "ground_truth",
        "source_sha256", "Baseline_pred"]
OUT = [f"{P}_status", f"{P}_pred", f"{P}_note", f"{P}_first_pass", f"{P}_independent_verdict",
       f"{P}_verified_verdict", f"{P}_claims", f"{P}_parse_status", f"{P}_flag",
       f"{P}_reply", f"{P}_model", f"{P}_version", f"{P}_error"]
UNRESOLVED = {"uncertain_keep_baseline": "UNKNOWN",
              "independent_analysis_error": "FORMAT_ERROR",
              "verification_response_error": "FORMAT_ERROR"}
DONE = {"OK", "UNKNOWN", "FORMAT_ERROR"}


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
        if prev and prev[f"{P}_status"] in DONE and prev["source_sha256"] == b["source_sha256"] \
                and prev[f"{P}_model"] == config.MODEL and prev[f"{P}_version"] == VERSION:
            row.update({k: prev[k] for k in OUT})
        else:
            row.update(dict.fromkeys(OUT, ""), **{f"{P}_status": "PENDING"})
        rows.append(row)
    fields = KEEP + OUT

    def save():
        write_csv(RESULT, rows, fields)

    save()
    for row in rows:
        if row[f"{P}_status"] in DONE:
            continue
        b = baseline[row["case_id"]]
        try:
            pred, reply = AST_v2.run_method3b_ast_verify(
                b["code"], b["cwe"], b["language"], report=b["Baseline_reply"])
        except LLMCallError as exc:
            row.update({f"{P}_status": "API_ERROR", f"{P}_error": str(exc)})
            save()
            print(f"{row['case_id']}: {exc} -> saved; re-run later to resume.")
            if exc.fatal:
                break
            continue
        except Exception as exc:  # parser / format problems stay unresolved, never Safe
            row.update({f"{P}_status": "ERROR", f"{P}_error": f"{type(exc).__name__}: {exc}"})
            save()
            print(f"{row['case_id']} ERROR {exc}")
            continue
        log = AST_v2.AST_VERIFY_LOG.get(AST_v2._m3_key(b["code"]), {})
        note = log.get("note", "")
        status = UNRESOLVED.get(note, "OK")
        row.update({f"{P}_status": status, f"{P}_pred": str(pred) if status == "OK" else "",
                    f"{P}_note": note, f"{P}_first_pass": str(log.get("first_pass", "")),
                    f"{P}_independent_verdict": log.get("independent_verdict", ""),
                    f"{P}_verified_verdict": log.get("verified_verdict", ""),
                    f"{P}_claims": json.dumps(log.get("claims", {})),
                    f"{P}_parse_status": log.get("parse_status", ""), f"{P}_flag": log.get("flag", ""),
                    f"{P}_reply": reply, f"{P}_model": config.MODEL, f"{P}_version": VERSION,
                    f"{P}_error": ""})
        save()
        print(f"{row['case_id']} {status:12} gt={b['ground_truth']!s:5} base={b['Baseline_pred']!s:5} "
              f"pred={row[f'{P}_pred']:5} {note}")
    done = sum(r[f"{P}_status"] in DONE for r in rows)
    print(f"done {done}/48 -> {RESULT}")


if __name__ == "__main__":
    main()
