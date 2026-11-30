# Dataset views

Views of one observed live run; inspect missing results, errors and reference-label scope before interpreting performance.

- Requested model: gpt-5.4-mini-2026-03-17
- Provider: openai_responses
- Protocol hash: a0ecb4cd478f726899bbf7d4f7cc9391092078c803c25a649d347cae7369fc88

CSV/JSON rates are fractions from 0 to 1, not percentages. Undefined rates are null/blank.
Counts use this run's actual plan. Views overlap; do not sum their samples, calls or tokens.
Errors and missing records stay in the denominator. No external Gemini results are imported.

## full_run

All samples in this run plan

Actual unique samples: 48; planned evaluations: 144.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 24/24 | 24/0/17/7 | 0/0 | 0/0 | 70.83% | 100.00% | 100.00% | 100.00% | 48 |
| G4 | 0 | 24/24 | 23/0/10/13 | 1/1 | 0/0 | N/A | N/A | 95.83% | 95.83% | 48 |
| S1 | 0 | 24/24 | 23/1/11/13 | 0/0 | 0/0 | 45.83% | 95.83% | 95.83% | 100.00% | 48 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## C_only

Saved language is C

Actual unique samples: 36; planned evaluations: 108.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 18/18 | 18/0/16/2 | 0/0 | 0/0 | 88.89% | 100.00% | 100.00% | 100.00% | 36 |
| G4 | 0 | 18/18 | 17/0/10/8 | 1/0 | 0/0 | N/A | N/A | 94.44% | 97.22% | 36 |
| S1 | 0 | 18/18 | 17/1/10/8 | 0/0 | 0/0 | 55.56% | 94.44% | 94.44% | 100.00% | 36 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## shared_cwes_22_77_79

Target CWE is 22, 77 or 79; not the first 18 records

Actual unique samples: 18; planned evaluations: 54.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 9/9 | 9/0/7/2 | 0/0 | 0/0 | 77.78% | 100.00% | 100.00% | 100.00% | 18 |
| G4 | 0 | 9/9 | 9/0/3/5 | 0/1 | 0/0 | N/A | N/A | 100.00% | 94.44% | 18 |
| S1 | 0 | 9/9 | 8/1/4/5 | 0/0 | 0/0 | 44.44% | 88.89% | 88.89% | 100.00% | 18 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-190

Target CWE is CWE-190

Actual unique samples: 6; planned evaluations: 18.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 2/0/3/0 | 1/0 | 0/0 | N/A | N/A | 66.67% | 83.33% | 6 |
| S1 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-22

Target CWE is CWE-22

Actual unique samples: 6; planned evaluations: 18.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-416

Target CWE is CWE-416

Actual unique samples: 6; planned evaluations: 18.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-476

Target CWE is CWE-476

Actual unique samples: 6; planned evaluations: 18.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-77

Target CWE is CWE-77

Actual unique samples: 6; planned evaluations: 18.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-787

Target CWE is CWE-787

Actual unique samples: 6; planned evaluations: 18.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-79

Target CWE is CWE-79

Actual unique samples: 6; planned evaluations: 18.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/0/2 | 0/1 | 0/0 | N/A | N/A | 100.00% | 83.33% | 6 |
| S1 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-89

Target CWE is CWE-89

Actual unique samples: 6; planned evaluations: 18.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| G4 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| S1 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.
