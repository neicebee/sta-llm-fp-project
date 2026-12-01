# 결과 파일 형식

`scripts/evaluate_all.py`가 읽을 수 있도록 모든 기법은 아래 형식으로 결과를 저장합니다.

- 위치: `results/<기법 폴더>/<이름>_result.csv` (UTF-8)
- 행: `case-01` ~ `case-48` 각 1행
- 필수 열

| 열 | 의미 |
| --- | --- |
| `case_id` | `data/hc48/hc48.csv`와 같은 ID |
| `source_sha256` | 입력 코드 해시 (권장, 있으면 데이터와 대조) |
| `<Prefix>_status` | 성공이면 `OK`. 그 외 값(`API_ERROR`, `ERROR`, `UNKNOWN` 등)은 보류로 집계 |
| `<Prefix>_pred` | `True`(취약) / `False`(안전) / 빈 값(보류) |
| `<Prefix>_model` | 사용 모델 (공통 baseline과 같아야 함) |
| `<Prefix>_reply` | 원응답 (사례 분석용) |

현재 Prefix: `Baseline`, `M1_G4R`, `M1_S1R`, `Method2`, `Method2b`, `Method3`, `Method3b`.

## 새 기법 추가

1. 위 형식으로 결과 CSV를 만듭니다.
2. `scripts/evaluate_all.py`의 `METHODS`에 `(표시 이름, 파일 경로, pred 열, status 열, "OK")`를 추가합니다.
3. `python scripts/evaluate_all.py`를 실행하면 `results/integrated/`가 갱신됩니다.

## 통합 출력

| 파일 | 내용 |
| --- | --- |
| `results/integrated/metrics.csv` | 기법별 TP/FN/FP/TN, 보류 수, Recall, FPR, Accuracy, End-to-end Recall, Coverage |
| `results/integrated/metrics_by_cwe.csv` | 같은 지표의 CWE별 분할 |
| `results/integrated/case_matrix.csv` | 사례별 정답과 기법별 판정 (성공·실패 사례 선정용) |

Recall·FPR·Accuracy는 판정이 난 사례만으로 계산합니다. 보류가 있으면 End-to-end Recall과 Coverage를 함께 보고합니다.
