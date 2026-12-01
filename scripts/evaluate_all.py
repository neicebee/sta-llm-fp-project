"""Integrate every method's result file against the shared baseline.

    python scripts/evaluate_all.py

Outputs (results/integrated/):
  metrics.csv          one row per method, all 48 cases in the denominator
  metrics_by_cwe.csv   same, split by CWE
  case_matrix.csv      per-case predictions of every method (for case studies)

A method whose result file is missing is reported as "not run". Predictions
that are not True/False (REVIEW, UNKNOWN, errors) count as unresolved.
To add a method, append an entry to METHODS (see docs/RESULT_FORMAT.md).
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from sta_common import config, confusion, load_dataset, parse_pred, read_csv, write_csv  # noqa: E402

R = config.RESULTS_DIR
# (label, result csv, prediction column, status column, OK status value)
METHODS = [
    ("Baseline", config.BASELINE_CSV, "Baseline_pred", "Baseline_status", "OK"),
    ("M1 Prompt (G4R, reconstructed)", R / "m1_prompt_engineering" / "m1_G4R_result.csv", "M1_G4R_pred", "M1_G4R_status", "OK"),
    ("M1 Prompt (S1R ablation, reconstructed)", R / "m1_prompt_engineering" / "m1_S1R_result.csv", "M1_S1R_pred", "M1_S1R_status", "OK"),
    ("M2 LLM re-verification", R / "m2_llm_verification" / "m2_result.csv", "Method2_pred", "Method2_status", "OK"),
    ("M2b CWE-targeted re-verification", R / "m2_llm_verification" / "m2b_result.csv", "Method2b_pred", "Method2b_status", "OK"),
    ("M3 AST verification", R / "m3_ast_verification" / "m3_result.csv", "Method3_pred", "Method3_status", "OK"),
    ("M3b AST verification v2", R / "m3_ast_verification" / "m3b_result.csv", "Method3b_pred", "Method3b_status", "OK"),
]


def load_preds(path, pred_col, status_col, ok, dataset):
    rows = {r["case_id"]: r for r in read_csv(path)}
    preds = {}
    for d in dataset:
        r = rows.get(d["case_id"])
        if r is None:
            raise ValueError(f"{path}: missing {d['case_id']}")
        if r.get("source_sha256", d["source_sha256"]) != d["source_sha256"]:
            raise ValueError(f"{path}: {d['case_id']} code differs from data/hc48")
        preds[d["case_id"]] = parse_pred(r[pred_col]) if r[status_col] == ok else None
    return preds


def main():
    dataset = load_dataset()
    out_dir = R / "integrated"
    metrics, by_cwe = [], []
    matrix = [{k: d[k] for k in ("case_id", "cwe", "language", "filename", "difficulty", "ground_truth")}
              for d in dataset]
    cwes = sorted({d["cwe"] for d in dataset}, key=lambda c: int(c.split("-")[1]))

    for label, path, pred_col, status_col, ok in METHODS:
        if not Path(path).is_file():
            metrics.append({"Method": label, "Status": "not run"})
            continue
        preds = load_preds(path, pred_col, status_col, ok, dataset)
        truths = [d["ground_truth"] for d in dataset]
        ordered = [preds[d["case_id"]] for d in dataset]
        metrics.append({"Method": label, "Status": "ok", **confusion(truths, ordered)})
        for cwe in cwes:
            idx = [i for i, d in enumerate(dataset) if d["cwe"] == cwe]
            by_cwe.append({"Method": label, "CWE": cwe,
                           **confusion([truths[i] for i in idx], [ordered[i] for i in idx])})
        for row, p in zip(matrix, ordered):
            row[label] = "" if p is None else str(p)

    metric_fields = ["Method", "Status", "N", "TP", "FN", "FP", "TN", "Unresolved_pos", "Unresolved_neg",
                     "Recall (%)", "FPR (%)", "Accuracy (%)", "End-to-end Recall (%)", "Coverage (%)"]
    write_csv(out_dir / "metrics.csv", metrics, metric_fields)
    write_csv(out_dir / "metrics_by_cwe.csv", by_cwe, ["Method", "CWE"] + metric_fields[2:])
    write_csv(out_dir / "case_matrix.csv", matrix, list(matrix[0].keys()))

    print(f"{'Method':28} {'Recall':>8} {'FPR':>8} {'Acc':>8} {'Cover':>8}")
    for m in metrics:
        if m["Status"] != "ok":
            print(f"{m['Method']:28} {'(not run)':>8}")
            continue
        print(f"{m['Method']:28} {m['Recall (%)']!s:>8} {m['FPR (%)']!s:>8} "
              f"{m['Accuracy (%)']!s:>8} {m['Coverage (%)']!s:>8}")
    print(f"-> {out_dir}")


if __name__ == "__main__":
    main()
