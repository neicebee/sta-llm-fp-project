"""Run Method3 (AST evidence verification) on the shared frozen baseline.

    python methods/m3_ast_verification/run_method3.py            # resume
    python methods/m3_ast_verification/run_method3.py --new      # start over

Writes results/m3_ast_verification/m3_result.csv (one row per case, resumable).
Baseline-Safe cases are kept Safe without an API call, so at most 32 calls run.
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1]), str(HERE)]

from sta_common import config, load_baseline, write_csv, read_csv  # noqa: E402
from sta_common.llm import LLMCallError  # noqa: E402

import ast_verify  # noqa: E402

RESULT = config.RESULTS_DIR / "m3_ast_verification" / "m3_result.csv"
RESULT_FIELDS = ["Method3_status", "Method3_pred", "Method3_reply", "Method3_model",
                 "Method3_flag", "Method3_parse_status", "Method3_claims", "Method3_note", "Method3_error"]
KEEP = ["case_id", "cwe", "cwe_name", "language", "filename", "difficulty", "ground_truth",
        "source_sha256", "Baseline_pred"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--new", action="store_true", help="ignore saved results and start over")
    args = ap.parse_args()

    baseline = load_baseline()
    saved = {} if args.new or not RESULT.is_file() else {r["case_id"]: r for r in read_csv(RESULT)}
    rows = []
    for case_id, b in sorted(baseline.items()):
        row = {k: b[k] for k in KEEP}
        prev = saved.get(case_id)
        if prev and prev["Method3_status"] == "OK" and prev["source_sha256"] == b["source_sha256"] \
                and prev["Method3_model"] == config.MODEL:
            row.update({k: prev[k] for k in RESULT_FIELDS})
        else:
            row.update(dict.fromkeys(RESULT_FIELDS, ""), Method3_status="PENDING")
        rows.append(row)
    fields = KEEP + RESULT_FIELDS
    write_csv(RESULT, rows, fields)

    for row in rows:
        if row["Method3_status"] == "OK":
            continue
        b = baseline[row["case_id"]]
        try:
            pred, reply = ast_verify.run_method3_ast_verify(
                b["code"], b["cwe"], b["language"], report=b["Baseline_reply"])
            log = ast_verify.AST_VERIFY_LOG.get(ast_verify._m3_key(b["code"]), {})
            row.update(Method3_status="OK", Method3_pred=str(pred), Method3_reply=reply,
                       Method3_model=config.MODEL, Method3_flag=log.get("flag", ""),
                       Method3_parse_status=log.get("parse_status", ""),
                       Method3_claims=json.dumps(log.get("claims", {})),
                       Method3_note=log.get("note", ""), Method3_error="")
        except LLMCallError as exc:
            row.update(Method3_status="API_ERROR", Method3_error=str(exc))
            write_csv(RESULT, rows, fields)
            print(f"{row['case_id']}: {exc} -> saved; re-run later to resume.")
            if exc.fatal:
                break
            continue
        except Exception as exc:  # parse/format problems stay unresolved, never Safe
            row.update(Method3_status="ERROR", Method3_error=f"{type(exc).__name__}: {exc}")
        write_csv(RESULT, rows, fields)
        print(f"{row['case_id']} {row['Method3_status']} pred={row['Method3_pred']} {row['Method3_note']}")

    done = sum(r["Method3_status"] == "OK" for r in rows)
    print(f"OK {done}/48 -> {RESULT}")


if __name__ == "__main__":
    main()
