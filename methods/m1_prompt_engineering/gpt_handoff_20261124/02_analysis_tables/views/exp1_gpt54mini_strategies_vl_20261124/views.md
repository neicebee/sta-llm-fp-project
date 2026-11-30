# Dataset views

Views of one observed live run; inspect missing results, errors and reference-label scope before interpreting performance.

- Requested model: gpt-5.4-mini-2026-03-17
- Provider: openai_responses
- Protocol hash: 468ea65ae392ec2d0c6e217c26ddba5d04aee24faabec6d5c8c71778269a79e0

CSV/JSON rates are fractions from 0 to 1, not percentages. Undefined rates are null/blank.
Counts use this run's actual plan. Views overlap; do not sum their samples, calls or tokens.
Errors and missing records stay in the denominator. No external Gemini results are imported.

## full_run

All samples in this run plan

Actual unique samples: 48; planned evaluations: 288.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 24/24 | 24/0/16/7 | 0/1 | 0/0 | N/A | N/A | 100.00% | 97.92% | 48 |
| D1_MITRE | 0 | 24/24 | 23/1/9/15 | 0/0 | 0/0 | 37.50% | 95.83% | 95.83% | 100.00% | 48 |
| D4 | 0 | 24/24 | 24/0/9/14 | 0/1 | 0/0 | N/A | N/A | 100.00% | 97.92% | 48 |
| R3 | 0 | 24/24 | 23/1/13/11 | 0/0 | 0/0 | 54.17% | 95.83% | 95.83% | 100.00% | 192 |
| R5 | 0 | 24/24 | 22/2/11/13 | 0/0 | 0/0 | 45.83% | 91.67% | 91.67% | 100.00% | 48 |
| S5 | 0 | 24/24 | 24/0/9/15 | 0/0 | 0/0 | 37.50% | 100.00% | 100.00% | 100.00% | 48 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## C_only

Saved language is C

Actual unique samples: 36; planned evaluations: 216.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 18/18 | 18/0/14/3 | 0/1 | 0/0 | N/A | N/A | 100.00% | 97.22% | 36 |
| D1_MITRE | 0 | 18/18 | 17/1/7/11 | 0/0 | 0/0 | 38.89% | 94.44% | 94.44% | 100.00% | 36 |
| D4 | 0 | 18/18 | 18/0/7/10 | 0/1 | 0/0 | N/A | N/A | 100.00% | 97.22% | 36 |
| R3 | 0 | 18/18 | 17/1/11/7 | 0/0 | 0/0 | 61.11% | 94.44% | 94.44% | 100.00% | 144 |
| R5 | 0 | 18/18 | 16/2/9/9 | 0/0 | 0/0 | 50.00% | 88.89% | 88.89% | 100.00% | 36 |
| S5 | 0 | 18/18 | 18/0/7/11 | 0/0 | 0/0 | 38.89% | 100.00% | 100.00% | 100.00% | 36 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## shared_cwes_22_77_79

Target CWE is 22, 77 or 79; not the first 18 records

Actual unique samples: 18; planned evaluations: 108.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 9/9 | 9/0/5/3 | 0/1 | 0/0 | N/A | N/A | 100.00% | 94.44% | 18 |
| D1_MITRE | 0 | 9/9 | 9/0/5/4 | 0/0 | 0/0 | 55.56% | 100.00% | 100.00% | 100.00% | 18 |
| D4 | 0 | 9/9 | 9/0/6/2 | 0/1 | 0/0 | N/A | N/A | 100.00% | 94.44% | 18 |
| R3 | 0 | 9/9 | 9/0/6/3 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 72 |
| R5 | 0 | 9/9 | 9/0/7/2 | 0/0 | 0/0 | 77.78% | 100.00% | 100.00% | 100.00% | 18 |
| S5 | 0 | 9/9 | 9/0/6/3 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 18 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-190

Target CWE is CWE-190

Actual unique samples: 6; planned evaluations: 36.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| D1_MITRE | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |
| D4 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| R3 | 0 | 3/3 | 2/1/1/2 | 0/0 | 0/0 | 33.33% | 66.67% | 66.67% | 100.00% | 24 |
| R5 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| S5 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-22

Target CWE is CWE-22

Actual unique samples: 6; planned evaluations: 36.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/1/1 | 0/1 | 0/0 | N/A | N/A | 100.00% | 83.33% | 6 |
| D1_MITRE | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| D4 | 0 | 3/3 | 3/0/2/0 | 0/1 | 0/0 | N/A | N/A | 100.00% | 83.33% | 6 |
| R3 | 0 | 3/3 | 3/0/2/1 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 24 |
| R5 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| S5 | 0 | 3/3 | 3/0/2/1 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-416

Target CWE is CWE-416

Actual unique samples: 6; planned evaluations: 36.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/2/1 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 6 |
| D1_MITRE | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| D4 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| R3 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 24 |
| R5 | 0 | 3/3 | 2/1/0/3 | 0/0 | 0/0 | 0.00% | 66.67% | 66.67% | 100.00% | 6 |
| S5 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-476

Target CWE is CWE-476

Actual unique samples: 6; planned evaluations: 36.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| D1_MITRE | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| D4 | 0 | 3/3 | 3/0/0/3 | 0/0 | 0/0 | 0.00% | 100.00% | 100.00% | 100.00% | 6 |
| R3 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 24 |
| R5 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| S5 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-77

Target CWE is CWE-77

Actual unique samples: 6; planned evaluations: 36.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| D1_MITRE | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| D4 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| R3 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 24 |
| R5 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |
| S5 | 0 | 3/3 | 3/0/3/0 | 0/0 | 0/0 | 100.00% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-787

Target CWE is CWE-787

Actual unique samples: 6; planned evaluations: 36.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/2/1 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 6 |
| D1_MITRE | 0 | 3/3 | 3/0/2/1 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 6 |
| D4 | 0 | 3/3 | 3/0/2/1 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 6 |
| R3 | 0 | 3/3 | 3/0/2/1 | 0/0 | 0/0 | 66.67% | 100.00% | 100.00% | 100.00% | 24 |
| R5 | 0 | 3/3 | 2/1/2/1 | 0/0 | 0/0 | 66.67% | 66.67% | 66.67% | 100.00% | 6 |
| S5 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-79

Target CWE is CWE-79

Actual unique samples: 6; planned evaluations: 36.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| D1_MITRE | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| D4 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| R3 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 24 |
| R5 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| S5 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.

## CWE-89

Target CWE is CWE-89

Actual unique samples: 6; planned evaluations: 36.

| Strategy | Repeat | N+/N- | TP/FN/FP/TN | U+/U- | E+/E- | FPR | Recall | E2E recall | Coverage | Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| D1_MITRE | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| D4 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| R3 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 24 |
| R5 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |
| S5 | 0 | 3/3 | 3/0/1/2 | 0/0 | 0/0 | 33.33% | 100.00% | 100.00% | 100.00% | 6 |

Conditional rates, unknown/error rates and usage observation limits are retained in views.json and views.csv.
