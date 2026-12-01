"""Offline analysis of the M3b result files (issues #14, #15). No API calls.

    python scripts/analyze_m3b_stages.py

For every M3b run (official run 1 and results/repeats/r<N>/):
  * metrics if Stage 1 (independent AST analysis), Stage 2 (cross-check) or the
    final gated prediction were used alone                      -> issue #14
  * corrected note: cases where the two stages disagreed but the final verdict
    happened to equal the baseline were logged as ast_confirmed_baseline in the
    run-time files (fixed in AST_v2.py for future runs)          -> issue #14
  * verdict/evidence contradictions in BOTH directions for each stage -> issue #15
      A: verdict "Safe" with at least one vulnerability_evidence item
      B: verdict "Vulnerable" with at least one safety_evidence item
    These are structural flags only; contradictions stated in the free-text
    reason (e.g. case-24, run 1) are not detected and are listed in the report.

Outputs (results/integrated/):
  m3b_stage_metrics.csv     run x {Stage 1, Stage 2, Final}: confusion + metrics
  m3b_stage_cases.csv       per case x run: both stage verdicts, final, run-time
                            note, corrected note, contradiction flags
The run-time result files are not modified.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from sta_common import config, confusion, load_dataset, read_csv, write_csv  # noqa: E402

OFFICIAL = config.RESULTS_DIR / "m3_ast_verification" / "m3b_result.csv"


def runs():
    out = [(1, OFFICIAL)]
    rep = config.RESULTS_DIR / "repeats"
    for d in sorted(rep.glob("r*"), key=lambda p: int(p.name[1:])) if rep.is_dir() else []:
        if (d / OFFICIAL.name).is_file():
            out.append((int(d.name[1:]), d / OFFICIAL.name))
    return out


def as_pred(v):
    return {"Vulnerable": True, "Safe": False}.get(v)   # Uncertain / missing -> unresolved


def main():
    dataset = load_dataset()
    truths = [d["ground_truth"] for d in dataset]
    metrics, cases = [], []
    for n, path in runs():
        rows = {r["case_id"]: r for r in read_csv(path)}
        stage = {"Stage 1 (independent)": [], "Stage 2 (cross-check)": [], "Final (gated)": []}
        contra = {"Stage 1": {"A": 0, "B": 0}, "Stage 2": {"A": 0, "B": 0}}
        for d in dataset:
            r = rows[d["case_id"]]
            analysis = json.loads(r["Method3b_reply"].split("\n", 1)[1]).get("analysis") or {}
            s1, s2 = analysis.get("independent") or {}, analysis.get("verified") or {}
            v1, v2 = r["Method3b_independent_verdict"], r["Method3b_verified_verdict"]
            final = {"True": True, "False": False}.get(r["Method3b_pred"])
            stage["Stage 1 (independent)"].append(as_pred(v1))
            stage["Stage 2 (cross-check)"].append(as_pred(v2))
            stage["Final (gated)"].append(final)

            flags = []
            for name, s in (("Stage 1", s1), ("Stage 2", s2)):
                if s.get("verdict") == "Safe" and s.get("vulnerability_evidence"):
                    contra[name]["A"] += 1
                    flags.append(f"{name}:A")
                if s.get("verdict") == "Vulnerable" and s.get("safety_evidence"):
                    contra[name]["B"] += 1
                    flags.append(f"{name}:B")

            note = r["Method3b_note"]
            corrected = note
            if note == "ast_confirmed_baseline" and v1 and v2 and v1 != v2:
                corrected = "stages_disagree_same_as_baseline"
            cases.append({"Run": n, "case_id": d["case_id"], "cwe": d["cwe"],
                          "ground_truth": d["ground_truth"], "Baseline_pred": r["Baseline_pred"],
                          "Stage1_verdict": v1, "Stage2_verdict": v2, "Final_pred": r["Method3b_pred"],
                          "Note_runtime": note, "Note_corrected": corrected,
                          "Contradiction_flags": ";".join(flags)})
        for label, preds in stage.items():
            m = confusion(truths, preds)
            row = {"Run": n, "Decision": label, **m}
            if label.startswith("Stage"):
                key = label.split(" (")[0]
                row["Contradiction A (Safe + vuln evidence)"] = contra[key]["A"]
                row["Contradiction B (Vulnerable + safety evidence)"] = contra[key]["B"]
            metrics.append(row)

    out = config.RESULTS_DIR / "integrated"
    mfields = list(dict.fromkeys(k for m in metrics for k in m))
    write_csv(out / "m3b_stage_metrics.csv", metrics, mfields)
    write_csv(out / "m3b_stage_cases.csv", cases, list(cases[0].keys()))

    for m in metrics:
        print(f"r{m['Run']} {m['Decision']:24} TP{m['TP']} FN{m['FN']} FP{m['FP']} TN{m['TN']} "
              f"Rec={m['Recall (%)']} FPR={m['FPR (%)']} Acc={m['Accuracy (%)']} "
              f"A={m.get('Contradiction A (Safe + vuln evidence)', '')} "
              f"B={m.get('Contradiction B (Vulnerable + safety evidence)', '')}")
    for c in cases:
        if c["Stage1_verdict"] != c["Stage2_verdict"]:
            print(f"  r{c['Run']} {c['case_id']} S1={c['Stage1_verdict']} S2={c['Stage2_verdict']} "
                  f"final={c['Final_pred']} {c['Note_runtime']} -> {c['Note_corrected']}")
    print(f"-> {out}")


if __name__ == "__main__":
    main()
