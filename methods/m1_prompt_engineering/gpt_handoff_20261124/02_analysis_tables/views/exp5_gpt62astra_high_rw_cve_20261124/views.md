# Dataset views

Views of one observed live run; inspect missing results, errors and reference-label scope before interpreting performance.

- Requested model: gpt-6.2-astra
- Provider: openai_responses
- Protocol hash: faa74532dc1f4ab66ab849154218a781cd201ae86bf56f3a24c482fe6b0f78a3

CSV/JSON rates are fractions from 0 to 1, not percentages. Undefined rates are null/blank.
Counts use this run's actual plan. Views overlap; do not sum their samples, calls or tokens.
Errors and missing records stay in the denominator. No external Gemini results are imported.

## full_run

All samples in this run plan

Actual unique samples: 30; planned evaluations: 120.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 15/15 | 12/1/13/2 | 2/0 | 0/0 | N/A | N/A | 80.00% | 93.33% | 30 |
| G4 | 0 | 15/15 | 9/2/10/2 | 4/3 | 0/0 | N/A | N/A | 60.00% | 76.67% | 30 |
| R2 | 0 | 15/15 | 10/2/10/2 | 3/3 | 0/0 | N/A | N/A | 66.67% | 80.00% | 30 |
| S1 | 0 | 15/15 | 10/2/10/2 | 3/3 | 0/0 | N/A | N/A | 66.67% | 80.00% | 30 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## C_only

Saved language is C

Actual unique samples: 30; planned evaluations: 120.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 15/15 | 12/1/13/2 | 2/0 | 0/0 | N/A | N/A | 80.00% | 93.33% | 30 |
| G4 | 0 | 15/15 | 9/2/10/2 | 4/3 | 0/0 | N/A | N/A | 60.00% | 76.67% | 30 |
| R2 | 0 | 15/15 | 10/2/10/2 | 3/3 | 0/0 | N/A | N/A | 66.67% | 80.00% | 30 |
| S1 | 0 | 15/15 | 10/2/10/2 | 3/3 | 0/0 | N/A | N/A | 66.67% | 80.00% | 30 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## shared_cwes_22_77_79

Target CWE is 22, 77 or 79; not the first 18 records

Actual unique samples: 0; planned evaluations: 0.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-190

Target CWE is CWE-190

Actual unique samples: 8; planned evaluations: 32.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 4/4 | 4/0/4/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 8 |
| G4 | 0 | 4/4 | 3/1/3/1 | 0/0 | 0/0 | 75.00% | 75.00% | 75.00% | 100.00% | 8 |
| R2 | 0 | 4/4 | 3/1/3/1 | 0/0 | 0/0 | 75.00% | 75.00% | 75.00% | 100.00% | 8 |
| S1 | 0 | 4/4 | 3/1/3/1 | 0/0 | 0/0 | 75.00% | 75.00% | 75.00% | 100.00% | 8 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-416

Target CWE is CWE-416

Actual unique samples: 2; planned evaluations: 8.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 1/1 | 0/0/1/0 | 1/0 | 0/0 | N/A | N/A | 0.00% | 50.00% | 2 |
| G4 | 0 | 1/1 | 0/0/0/0 | 1/1 | 0/0 | N/A | N/A | 0.00% | 0.00% | 2 |
| R2 | 0 | 1/1 | 0/0/0/0 | 1/1 | 0/0 | N/A | N/A | 0.00% | 0.00% | 2 |
| S1 | 0 | 1/1 | 0/0/0/0 | 1/1 | 0/0 | N/A | N/A | 0.00% | 0.00% | 2 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-476

Target CWE is CWE-476

Actual unique samples: 8; planned evaluations: 32.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 4/4 | 3/1/3/1 | 0/0 | 0/0 | 75.00% | 75.00% | 75.00% | 100.00% | 8 |
| G4 | 0 | 4/4 | 3/0/4/0 | 1/0 | 0/0 | N/A | N/A | 75.00% | 87.50% | 8 |
| R2 | 0 | 4/4 | 4/0/4/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 8 |
| S1 | 0 | 4/4 | 4/0/4/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 8 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-787

Target CWE is CWE-787

Actual unique samples: 12; planned evaluations: 48.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 6/6 | 5/0/5/1 | 1/0 | 0/0 | N/A | N/A | 83.33% | 91.67% | 12 |
| G4 | 0 | 6/6 | 3/1/3/1 | 2/2 | 0/0 | N/A | N/A | 50.00% | 66.67% | 12 |
| R2 | 0 | 6/6 | 3/1/3/1 | 2/2 | 0/0 | N/A | N/A | 50.00% | 66.67% | 12 |
| S1 | 0 | 6/6 | 3/1/3/1 | 2/2 | 0/0 | N/A | N/A | 50.00% | 66.67% | 12 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.
