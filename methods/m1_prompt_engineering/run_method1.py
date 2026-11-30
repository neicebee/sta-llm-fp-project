"""DEPRECATED — kit-adapter runner for the original G4/S1; not used (issue #2).

Use run_method1_g4r.py (M1 in the shared table) and run_method1_s1r.py (ablation).
Kept for reference only. Running it would need, besides the kit's missing
`promptbench` package, changes to integrations/team_colab_adapter.py: it always
loads the verdict-first schema (assessment.schema.json) and data/benchmark/fewshot.json,
which is not in this repository. Without promptbench it stops before any API call.

    python methods/m1_prompt_engineering/run_method1.py --strategy G4

Writes results/m1_prompt_engineering/m1_<strategy>_result.csv. UNKNOWN / errors are
kept as unresolved (empty pred), never converted to Safe.
"""
import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))

from sta_common import config, load_dataset, read_csv, write_csv  # noqa: E402
from sta_common.llm import call_llm  # noqa: E402

DEFAULT_KIT = HERE / "gpt_handoff_20261124" / "04_prompts_schemas_and_docs"
RETRYABLE = {"api_error", "adapter_call_limit", "empty_output"}
DONE = lambda status: status not in {"", "PENDING", "API_ERROR"}  # noqa: E731
KEEP = ["case_id", "cwe", "cwe_name", "language", "filename", "difficulty", "ground_truth", "source_sha256"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--strategy", default="G4")
    ap.add_argument("--kit-root", type=Path, default=DEFAULT_KIT)
    ap.add_argument("--new", action="store_true")
    args = ap.parse_args()

    if not (args.kit_root / "promptbench").is_dir():
        sys.exit(f"promptbench not found under {args.kit_root}. This runner is deprecated; see the note at the top of this file.")
    sys.path.insert(0, str(args.kit_root))
    from integrations.team_colab_adapter import UnresolvedAssessment, configure_adapter

    sid = args.strategy
    p = f"M1_{sid}"
    fields_out = [f"{p}_status", f"{p}_pred", f"{p}_reply", f"{p}_model", f"{p}_error"]
    result = config.RESULTS_DIR / "m1_prompt_engineering" / f"m1_{sid}_result.csv"
    adapter = configure_adapter(call_llm, strategy_id=sid, project_root=args.kit_root, max_calls=200)
    method = adapter.run_baseline if sid == "S1" else adapter.run_method1_prompt

    saved = {} if args.new or not result.is_file() else {r["case_id"]: r for r in read_csv(result)}
    rows = []
    for d in load_dataset():
        row = {k: d[k] for k in KEEP}
        prev = saved.get(d["case_id"])
        if prev and DONE(prev[f"{p}_status"]) and prev[f"{p}_model"] == config.MODEL:
            row.update({k: prev[k] for k in fields_out})
        else:
            row.update(dict.fromkeys(fields_out, ""), **{f"{p}_status": "PENDING"})
        rows.append((d, row))
    fields = KEEP + fields_out

    def save():
        write_csv(result, [r for _, r in rows], fields)

    save()
    for d, row in rows:
        if DONE(row[f"{p}_status"]):
            continue
        try:
            pred, raw = method(d["code"], cwe=d["cwe"], lang=d["language"])
            row.update({f"{p}_status": "OK", f"{p}_pred": str(pred), f"{p}_reply": raw,
                        f"{p}_model": config.MODEL, f"{p}_error": ""})
        except UnresolvedAssessment as exc:
            if exc.status in RETRYABLE:  # adapter wraps call_llm failures (e.g. 429) here
                row.update({f"{p}_status": "API_ERROR", f"{p}_error": exc.detail})
                save()
                print(f"{row['case_id']}: {exc.detail} -> saved; stopping. Re-run later to resume.")
                break
            row.update({f"{p}_status": exc.status.upper(), f"{p}_pred": "", f"{p}_reply": str(exc.raw),
                        f"{p}_model": config.MODEL, f"{p}_error": exc.detail})
        save()
        print(f"{row['case_id']} {row[f'{p}_status']} pred={row[f'{p}_pred']}")
    print(f"-> {result}")


if __name__ == "__main__":
    main()
