"""Method2 as a script — same prompt and parser as Method2.ipynb, for repeat runs (issue #5).

    python methods/m2_llm_verification/run_method2.py --out results/repeats/r2/m2_result.csv

The prompt, build_prompt() and parse_literal_zero() are executed from the notebook's
own cell ("# 2. 보고서 재검증 프롬프트 및 실행 함수"), so the notebook stays the single
source of the method. Calls go through sta_common.call_llm (same model, temperature 0,
JSON mode). The official result (results/m2_llm_verification/m2_result.csv) comes from
the notebook; this script writes the same Method2_* columns to --out and resumes
from it. REVIEW / FORMAT_ERROR stay unresolved (empty pred).
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from sta_common import config, load_baseline, read_csv, write_csv  # noqa: E402
from sta_common.llm import LLMCallError, call_llm  # noqa: E402

NOTEBOOK = HERE / "Method2.ipynb"
CELL_MARK = "# 2. 보고서 재검증 프롬프트 및 실행 함수"
KEEP = ["case_id", "cwe", "cwe_name", "language", "filename", "difficulty", "ground_truth",
        "source_sha256", "Baseline_pred"]
OUT = ["Method2_status", "Method2_decision", "Method2_pred", "Method2_reason", "Method2_reply",
       "Method2_model", "Method2_error", "Method2_normalization"]
DONE = {"OK", "FORMAT_ERROR"}


def load_notebook_method():
    cells = json.loads(NOTEBOOK.read_text(encoding="utf-8"))["cells"]
    src = next("".join(c["source"]) for c in cells
               if c["cell_type"] == "code" and "".join(c["source"]).startswith(CELL_MARK))
    ns = {}
    exec(compile(src, f"{NOTEBOOK.name}:{CELL_MARK}", "exec"), ns)  # defines only; no calls
    return ns["build_prompt"], ns["parse_literal_zero"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--new", action="store_true")
    args = ap.parse_args()
    build_prompt, parse_literal_zero = load_notebook_method()

    baseline = load_baseline()
    saved = {} if args.new or not args.out.is_file() else {r["case_id"]: r for r in read_csv(args.out)}
    rows = []
    for case_id, b in sorted(baseline.items()):
        row = {k: b[k] for k in KEEP}
        prev = saved.get(case_id)
        if prev and prev["Method2_status"] in DONE and prev["Method2_model"] == config.MODEL:
            row.update({k: prev[k] for k in OUT})
        else:
            row.update(dict.fromkeys(OUT, ""), Method2_status="PENDING")
        rows.append(row)

    def save():
        write_csv(args.out, rows, KEEP + OUT)

    save()
    for row in rows:
        if row["Method2_status"] in DONE:
            continue
        b = baseline[row["case_id"]]
        try:
            raw = call_llm(build_prompt(b["code"], b["Baseline_reply"]), json_mode=True)
        except LLMCallError as exc:
            row.update(Method2_status="API_ERROR", Method2_error=str(exc))
            save()
            print(f"{row['case_id']}: {exc} -> saved; re-run later to resume.")
            if exc.fatal:
                break
            continue
        row.update(dict.fromkeys(OUT, ""), Method2_model=config.MODEL, Method2_reply=raw)
        try:
            parsed, repaired = parse_literal_zero(raw)
        except (ValueError, TypeError) as exc:
            row.update(Method2_status="FORMAT_ERROR", Method2_error=str(exc))
        else:
            d = parsed["decision"]
            row.update(Method2_status="OK", Method2_decision=d,
                       Method2_pred={"SAFE": "False", "VULNERABLE": "True", "REVIEW": ""}[d],
                       Method2_reason=parsed["reason"],
                       Method2_normalization="ESCAPED_LITERAL_BACKSLASH_ZERO" if repaired else "")
        save()
        print(f"{row['case_id']} {row['Method2_status']:12} gt={b['ground_truth']!s:5} pred={row['Method2_pred']}")
    done = sum(r["Method2_status"] in DONE for r in rows)
    print(f"done {done}/48 -> {args.out}")


if __name__ == "__main__":
    main()
