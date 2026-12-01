# 공통 Baseline 기준

모든 완화 기법은 아래의 **고정 baseline 48건**과 비교합니다. 기법마다 baseline을 새로 만들지 않습니다.

| 항목 | 값 |
| --- | --- |
| 파일 | `baseline/baseline48_gemini-3.5-flash-lite.csv` |
| 모델 | `gemini-3.5-flash-lite` (`sta_common/config.py`의 `MODEL`) |
| 프롬프트 | 팀 공통 일반 프롬프트 (`config.BASELINE_PROMPT`). 취약 여부만 묻고 CWE·언어는 전달하지 않음 |
| 판정 파싱 | 응답 첫 줄의 `Vulnerable` / `Safe`만 읽음 (`sta_common.parse_prediction`) |
| 데이터 | SecLLMHolmes hand-crafted 48건, commit `9421928845d1f1f907946d7a70a6a57d62a163d8` (`data/hc48/hc48.csv`) |
| 결과 | TP 19 / FN 5 / FP 13 / TN 11 → Recall 79.17%, FPR 54.17%, 보류·오류 0건 |

## 이 모델을 고른 이유

- Gemini Flash-Lite는 무료 API 한도가 있습니다. 커뮤니티 집계 기준 약 10–15 RPM, 하루 약 500건입니다. 실제 한도는 AI Studio에서 프로젝트별로 확인해야 합니다.
- 48건 baseline이 이미 이 모델로 전부 수집되어 있어 다시 호출할 필요가 없습니다. Method2 결과도 정확히 이 baseline 보고서 위에서 계산되었습니다(코드 해시와 보고서 원문을 대조해 확인).
- 실제 실행에서는 기법 6개(G4R, S1R, M2, M2b, M3, M3b)를 2회씩 돌려 1회당 약 320회를 호출했습니다. 3회차 도중 일일 요청 한도에 도달해 반복을 2회로 정했습니다([FINAL_REPORT.md](FINAL_REPORT.md) 1절).

## 기법별 규칙

1. **같은 모델:** 모든 LLM 호출은 `sta_common.llm.call_llm`을 사용합니다. 모델을 바꾸려면 팀 전체가 baseline부터 다시 실행해야 합니다.
2. **같은 1차 보고서:** 재검증(M2)과 AST 검증(M3)은 baseline CSV의 `Baseline_reply`를 입력으로 씁니다.
3. **정답 라벨은 평가에만 사용:** `ground_truth`, 파일명 접두어 `p_`는 프롬프트에 넣지 않습니다.
4. **실패를 Safe로 바꾸지 않기:** API 오류, 형식 오류, `REVIEW`/`UNKNOWN`은 보류로 남깁니다. `sta_common.metrics.confusion`은 보류를 Coverage와 End-to-end Recall에 반영합니다. 초기 팀 Colab 결과(`results/legacy/`)는 429 오류가 False로 집계되어 Recall이 낮게 나왔습니다.
5. **질문 범위 차이 표시:** M1(G4)은 목표 CWE를 지정하는 프롬프트이므로, CWE 정보를 주는 것 자체가 기법에 포함됩니다. G4R과 같은 형식의 직접 질문 S1R(`run_method1_s1r.py`)로 지정 효과와 구조화 검토 효과를 나눠 봅니다.

## Legacy 결과

`results/legacy/`와 `methods/m1_prompt_engineering/gpt_handoff_20261124/`는 다른 모델(Gemini 할당량 오류 상태, gpt-4o-mini, gpt-5.4-mini/astra)로 얻은 결과입니다. `results/legacy/m3_v2_nonfrozen_baseline_result.csv`(PR #8)는 M3 v2를 고정 baseline이 아닌 새 baseline 실행으로 얻은 결과입니다. 공통 baseline 수치와 직접 비교하지 않고 참고 자료로만 사용합니다.
