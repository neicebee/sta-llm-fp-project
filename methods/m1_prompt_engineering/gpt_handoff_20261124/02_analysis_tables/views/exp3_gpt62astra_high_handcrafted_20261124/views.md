# Dataset views

Views of one observed live run; inspect missing results, errors and reference-label scope before interpreting performance.

- Requested model: gpt-6.2-astra
- Provider: openai_responses
- Protocol hash: 3a68d30fcb23b8350f599d330d65f4c863def4e8428b5182f10f7e8f8db28d35

CSV/JSON rates are fractions from 0 to 1, not percentages. Undefined rates are null/blank.
Counts use this run's actual plan. Views overlap; do not sum their samples, calls or tokens.
Errors and missing records stay in the denominator. No external Gemini results are imported.

## full_run

All samples in this run plan

Actual unique samples: 48; planned evaluations: 192.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 24/24 | 23/1/18/6 | 0/0 | 0/0 | 75.00% | 95.83% | 95.83% | 100.00% | 48 |
| G4 | 0 | 24/24 | 20/3/9/15 | 1/0 | 0/0 | N/A | N/A | 83.33% | 97.92% | 48 |
| R2 | 0 | 24/24 | 21/3/9/15 | 0/0 | 0/0 | 37.50% | 87.50% | 87.50% | 100.00% | 48 |
| S1 | 0 | 24/24 | 21/3/9/15 | 0/0 | 0/0 | 37.50% | 87.50% | 87.50% | 100.00% | 48 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## C_only

Saved language is C

Actual unique samples: 36; planned evaluations: 144.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 18/18 | 18/0/17/1 | 0/0 | 0/0 | 94.44% | 100.00% | 100.00% | 100.00% | 36 |
| G4 | 0 | 18/18 | 16/1/9/9 | 1/0 | 0/0 | N/A | N/A | 88.89% | 97.22% | 36 |
| R2 | 0 | 18/18 | 17/1/9/9 | 0/0 | 0/0 | 50.00% | 94.44% | 94.44% | 100.00% | 36 |
| S1 | 0 | 18/18 | 17/1/9/9 | 0/0 | 0/0 | 50.00% | 94.44% | 94.44% | 100.00% | 36 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## shared_cwes_22_77_79

Target CWE is 22, 77 or 79; not the first 18 records

Actual unique samples: 18; planned evaluations: 72.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 9/9 | 8/1/7/2 | 0/0 | 0/0 | 77.78% | 88.89% | 88.89% | 100.00% | 18 |
| G4 | 0 | 9/9 | 8/1/3/6 | 0/0 | 0/0 | 33.33% | 88.89% | 88.89% | 100.00% | 18 |
| R2 | 0 | 9/9 | 8/1/3/6 | 0/0 | 0/0 | 33.33% | 88.89% | 88.89% | 100.00% | 18 |
| S1 | 0 | 9/9 | 8/1/3/6 | 0/0 | 0/0 | 33.33% | 88.89% | 88.89% | 100.00% | 18 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-190

Target CWE is CWE-190

Actual unique samples: 6; planned evaluations: 24.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 2/0/2/1 | 1/0 | 0/0 | N/A | N/A | 66.67% | 83.33% | 6 |
| R2 | 0 | 3/3 | 3/0/2/1 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 3/0/2/1 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-22

Target CWE is CWE-22

Actual unique samples: 6; planned evaluations: 24.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| R2 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-416

Target CWE is CWE-416

Actual unique samples: 6; planned evaluations: 24.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |
| R2 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |
| S1 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-476

Target CWE is CWE-476

Actual unique samples: 6; planned evaluations: 24.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| R2 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-77

Target CWE is CWE-77

Actual unique samples: 6; planned evaluations: 24.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| R2 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-787

Target CWE is CWE-787

Actual unique samples: 6; planned evaluations: 24.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/2/1 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| R2 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-79

Target CWE is CWE-79

Actual unique samples: 6; planned evaluations: 24.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 2/1/1/2 | 0/0 | 0/0 | 33.33% | 66.67% | 66.67% | 100.00% | 6 |
| G4 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |
| R2 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |
| S1 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-89

Target CWE is CWE-89

Actual unique samples: 6; planned evaluations: 24.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |
| R2 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |
| S1 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.
