"""Repeat every method on the frozen baseline (issue #5).

    python scripts/run_repeats.py --run 2
    python scripts/run_repeats.py --run 3

Run 1 is the official result already in results/<method>/. Runs 2..N are written to
results/repeats/r<N>/ with the same file names and columns, by calling each method's
own runner with its output path redirected. Each runner resumes from its file, so the
same command continues after an interruption. The script stops at the first method
that is left incomplete (e.g. HTTP 429), so later methods do not burn the quota.
Approximate calls per run: G4R 48, S1R 48, M2 48, M2b 48, M3 32, M3b 96+.
"""
import argparse
import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from sta_common import config, read_csv  # noqa: E402

M = REPO / "methods"
# (name, runner file, result file name, status column, statuses that count as finished)
METHODS = [
    ("M1 G4R", M / "m1_prompt_engineering/run_method1_g4r.py", "m1_G4R_result.csv", "M1_G4R_status",
     {"OK", "UNKNOWN", "FORMAT_ERROR"}),
    ("M1 S1R", M / "m1_prompt_engineering/run_method1_s1r.py", "m1_S1R_result.csv", "M1_S1R_status",
     {"OK", "UNKNOWN", "FORMAT_ERROR"}),
    ("M2", M / "m2_llm_verification/run_method2.py", "m2_result.csv", "Method2_status",
     {"OK", "FORMAT_ERROR"}),
    ("M2b", M / "m2_llm_verification/run_method2b.py", "m2b_result.csv", "Method2b_status",
     {"OK", "UNKNOWN", "FORMAT_ERROR"}),
    ("M3", M / "m3_ast_verification/run_method3.py", "m3_result.csv", "Method3_status",
     {"OK", "ERROR"}),
    ("M3b", M / "m3_ast_verification/run_method3b.py", "m3b_result.csv", "Method3b_status",
     {"OK", "UNKNOWN", "FORMAT_ERROR", "ERROR"}),
]


def load(path):
    sys.path[:0] = [str(path.parent)]
    spec = importlib.util.spec_from_file_location(f"runner_{path.stem}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=int, required=True, help="repeat number (2 or more)")
    ap.add_argument("--only", nargs="*", help="method names to run, e.g. M2b M3b")
    args = ap.parse_args()
    if args.run < 2:
        sys.exit("run 1 is the official result in results/<method>/")
    out_dir = config.RESULTS_DIR / "repeats" / f"r{args.run}"

    for name, runner, fname, status_col, done in METHODS:
        if args.only and name.replace(" ", "") not in {o.replace(" ", "") for o in args.only}:
            continue
        out = out_dir / fname
        print(f"=== run {args.run}: {name} -> {out.relative_to(REPO)}", flush=True)
        mod = load(runner)
        if name == "M2":
            sys.argv = [str(runner), "--out", str(out)]
        else:
            mod.RESULT = out      # each runner reads its module-level RESULT at call time
            sys.argv = [str(runner)]
        mod.main()
        rows = read_csv(out)
        left = [r["case_id"] for r in rows if r[status_col] not in done]
        if left:
            sys.exit(f"{name}: {len(left)} case(s) unfinished ({', '.join(left[:5])}...). "
                     "Re-run the same command later to resume.")
    print(f"run {args.run} complete -> {out_dir.relative_to(REPO)}")


if __name__ == "__main__":
    main()
