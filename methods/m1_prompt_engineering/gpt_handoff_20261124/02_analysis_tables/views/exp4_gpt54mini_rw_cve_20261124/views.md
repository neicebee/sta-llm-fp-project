# Dataset views

Views of one observed live run; inspect missing results, errors and reference-label scope before interpreting performance.

- Requested model: gpt-5.4-mini-2026-03-17
- Provider: openai_responses
- Protocol hash: 016a3cd4f151b54cbbf7f74b5793f380715663e925af45962d18252ddfd08bde

CSV/JSON rates are fractions from 0 to 1, not percentages. Undefined rates are null/blank.
Counts use this run's actual plan. Views overlap; do not sum their samples, calls or tokens.
Errors and missing records stay in the denominator. No external Gemini results are imported.

## full_run

All samples in this run plan

Actual unique samples: 30; planned evaluations: 120.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 15/15 | 9/5/8/7 | 1/0 | 0/0 | N/A | N/A | 60.00% | 96.67% | 30 |
| G4 | 0 | 15/15 | 3/9/0/7 | 3/8 | 0/0 | N/A | N/A | 20.00% | 63.33% | 30 |
| R2 | 0 | 15/15 | 3/9/1/10 | 3/4 | 0/0 | N/A | N/A | 20.00% | 76.67% | 30 |
| S1 | 0 | 15/15 | 5/6/4/9 | 4/2 | 0/0 | N/A | N/A | 33.33% | 80.00% | 30 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## C_only

Saved language is C

Actual unique samples: 30; planned evaluations: 120.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 15/15 | 9/5/8/7 | 1/0 | 0/0 | N/A | N/A | 60.00% | 96.67% | 30 |
| G4 | 0 | 15/15 | 3/9/0/7 | 3/8 | 0/0 | N/A | N/A | 20.00% | 63.33% | 30 |
| R2 | 0 | 15/15 | 3/9/1/10 | 3/4 | 0/0 | N/A | N/A | 20.00% | 76.67% | 30 |
| S1 | 0 | 15/15 | 5/6/4/9 | 4/2 | 0/0 | N/A | N/A | 33.33% | 80.00% | 30 |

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
| B0 | 0 | 4/4 | 3/1/2/2 | 0/0 | 0/0 | 50.00% | 75.00% | 75.00% | 100.00% | 8 |
| G4 | 0 | 4/4 | 1/3/0/2 | 0/2 | 0/0 | N/A | N/A | 25.00% | 75.00% | 8 |
| R2 | 0 | 4/4 | 1/2/0/3 | 1/1 | 0/0 | N/A | N/A | 25.00% | 75.00% | 8 |
| S1 | 0 | 4/4 | 2/1/3/1 | 1/0 | 0/0 | N/A | N/A | 50.00% | 87.50% | 8 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-416

Target CWE is CWE-416

Actual unique samples: 2; planned evaluations: 8.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 1/1 | 0/0/0/1 | 1/0 | 0/0 | N/A | N/A | 0.00% | 50.00% | 2 |
| G4 | 0 | 1/1 | 0/1/0/0 | 0/1 | 0/0 | N/A | N/A | 0.00% | 50.00% | 2 |
| R2 | 0 | 1/1 | 0/1/0/1 | 0/0 | 0/0 | 0.00% | 0.00% | 0.00% | 100.00% | 2 |
| S1 | 0 | 1/1 | 0/1/0/1 | 0/0 | 0/0 | 0.00% | 0.00% | 0.00% | 100.00% | 2 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-476

Target CWE is CWE-476

Actual unique samples: 8; planned evaluations: 32.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 4/4 | 2/2/3/1 | 0/0 | 0/0 | 75.00% | 50.00% | 50.00% | 100.00% | 8 |
| G4 | 0 | 4/4 | 1/2/0/2 | 1/2 | 0/0 | N/A | N/A | 25.00% | 62.50% | 8 |
| R2 | 0 | 4/4 | 1/3/1/3 | 0/0 | 0/0 | 25.00% | 25.00% | 25.00% | 100.00% | 8 |
| S1 | 0 | 4/4 | 1/3/1/3 | 0/0 | 0/0 | 25.00% | 25.00% | 25.00% | 100.00% | 8 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-787

Target CWE is CWE-787

Actual unique samples: 12; planned evaluations: 48.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 6/6 | 4/2/3/3 | 0/0 | 0/0 | 50.00% | 66.67% | 66.67% | 100.00% | 12 |
| G4 | 0 | 6/6 | 1/3/0/3 | 2/3 | 0/0 | N/A | N/A | 16.67% | 58.33% | 12 |
| R2 | 0 | 6/6 | 1/3/0/3 | 2/3 | 0/0 | N/A | N/A | 16.67% | 58.33% | 12 |
| S1 | 0 | 6/6 | 2/1/0/4 | 3/2 | 0/0 | N/A | N/A | 33.33% | 58.33% | 12 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.
