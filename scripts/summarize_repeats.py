"""Mean and range of each method over repeat runs (issue #5).

    python scripts/summarize_repeats.py

Run 1 = official results (results/<method>/), runs 2.. = results/repeats/r<N>/.
Outputs (results/integrated/):
  repeats_by_run.csv     one row per method x run (same metrics as metrics.csv)
  repeats_summary.csv    per method: runs, mean / min / max of Recall, FPR, Accuracy,
                         Coverage, and how many cases changed verdict between runs
  repeats_by_case.csv    per case x method: verdicts of each run and whether they agree
The baseline is frozen (one run), so it appears once with no range.
"""
import statistics
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO), str(REPO / "scripts")]

from sta_common import config, confusion, load_dataset, write_csv  # noqa: E402
from evaluate_all import METHODS, load_preds  # noqa: E402

KEYS = ["Recall (%)", "FPR (%)", "Accuracy (%)", "End-to-end Recall (%)", "Coverage (%)"]


def run_paths(path):
    """Official file as run 1, then results/repeats/r<N>/<same name> in order."""
    paths = [(1, Path(path))]
    rep = config.RESULTS_DIR / "repeats"
    for d in sorted(rep.glob("r*"), key=lambda p: int(p.name[1:])) if rep.is_dir() else []:
        if (d / Path(path).name).is_file():
            paths.append((int(d.name[1:]), d / Path(path).name))
    return paths


def fmt(v):
    return "" if v is None else str(v)


def main():
    dataset = load_dataset()
    truths = [d["ground_truth"] for d in dataset]
    by_run, summary = [], []
    by_case = [{k: d[k] for k in ("case_id", "cwe", "filename", "ground_truth")} for d in dataset]

    for label, path, pred_col, status_col, ok in METHODS:
        if not Path(path).is_file():
            continue
        runs = []
        for n, p in (run_paths(path) if label != "Baseline" else [(1, Path(path))]):
            preds = load_preds(p, pred_col, status_col, ok, dataset)
            ordered = [preds[d["case_id"]] for d in dataset]
            m = confusion(truths, ordered)
            by_run.append({"Method": label, "Run": n, **m})
            runs.append((n, ordered, m))
        row = {"Method": label, "Runs": len(runs)}
        for k in KEYS:
            vals = [m[k] for _, _, m in runs if m[k] is not None]
            row[f"{k} mean"] = round(statistics.mean(vals), 2) if vals else None
            row[f"{k} min"] = min(vals) if vals else None
            row[f"{k} max"] = max(vals) if vals else None
        unstable = 0
        for i, case in enumerate(by_case):
            verdicts = [o[i] for _, o, _ in runs]
            for (n, _, _), v in zip(runs, verdicts):
                case[f"{label} r{n}"] = fmt(v)
            if len(set(verdicts)) > 1:
                unstable += 1
        row["Cases with changed verdict"] = unstable
        summary.append(row)

    out = config.RESULTS_DIR / "integrated"
    write_csv(out / "repeats_by_run.csv", by_run, list(by_run[0].keys()))
    write_csv(out / "repeats_summary.csv", summary, list(summary[0].keys()))
    write_csv(out / "repeats_by_case.csv", by_case, list(by_case[0].keys()))

    print(f"{'Method':42} {'runs':>4} {'Recall mean [min-max]':>24} {'FPR mean [min-max]':>24} {'Acc mean':>9} {'unstable':>8}")
    for r in summary:
        print(f"{r['Method'][:42]:42} {r['Runs']:>4} "
              f"{r['Recall (%) mean']!s:>8} [{r['Recall (%) min']}-{r['Recall (%) max']}]".ljust(80)[:80]
              + f" {r['FPR (%) mean']!s:>8} [{r['FPR (%) min']}-{r['FPR (%) max']}]"
              f" {r['Accuracy (%) mean']!s:>9} {r['Cases with changed verdict']:>8}")
    print(f"-> {out}")


if __name__ == "__main__":
    main()
