# LLM 취약점 분석의 허위 취약점(FP) 재현 및 완화

안전·신뢰 AI 구현 팀 프로젝트입니다. LLM이 안전한 코드를 취약하다고 판단하는 오탐(False Positive)을 SecLLMHolmes hand-crafted 데이터셋 48건에서 재현하고, 세 가지 완화 기법의 FPR·Recall을 **하나의 공통 baseline**과 비교합니다.

| 기법 | 내용 | 상태 |
| --- | --- | --- |
| Baseline | 팀 일반 프롬프트, Gemini 3.5 Flash-Lite | 완료 (Recall 79.17%, FPR 54.17%) |
| M1 프롬프트 엔지니어링 | 팀 제안 G4를 명세로 재구성한 G4R (공통 비교표 기준) | 완료 (Recall 91.67%, FPR 37.5%) |
| M1 ablation S1R | G4R과 같은 형식의 목표 CWE 직접 질문 (`run_method1_s1r.py`) | 완료 (Recall 91.3%, FPR 25.0%, 보류 1건) |
| M2 LLM 보고서 재검증 | baseline 보고서를 같은 모델로 다시 검증 | 완료 (Recall 87.5%, FPR 75.0%) |
| M2b 목표 CWE 지정 재검증 | M2 + 목표 CWE 지정, 범위 밖 결함 분리, 판정 마지막 (`run_method2b.py`) | 완료 (Recall 86.96%, FPR 41.67%, 보류 1건) |
| M3 AST 근거 검증 | AST/tree-sitter 사실을 근거로 보고서 검증 | 완료 (Recall 33.33%, FPR 8.33%, 판정 모순 15건) |
| M3b AST 근거 검증 v2 | 독립 AST 분석 + 교차 검증 (`AST_v2.py`, `run_method3b.py`) | 완료 (Recall 91.67%, FPR 33.33%) |

통합 지표는 [results/integrated/metrics.csv](results/integrated/metrics.csv)에, 최종 보고서는 [docs/FINAL_REPORT.md](docs/FINAL_REPORT.md)에 있습니다. 표의 수치는 1회차(공식) 결과이고, 2회 반복 평균은 최종 보고서 3절에 있습니다.

공통 기준은 [docs/BASELINE.md](docs/BASELINE.md)를 먼저 읽어 주세요.

## 디렉터리 구조

```
.
├── baseline/                 공통 고정 baseline 48건 (모든 기법의 비교 기준, 수정 금지)
├── data/hc48/hc48.csv        데이터셋 48건 (코드, CWE, 언어, 난이도, 정답, 해시)
├── docs/
│   ├── BASELINE.md           공통 baseline 기준과 기법별 규칙
│   ├── RESULT_FORMAT.md      결과 CSV 형식, 새 기법 추가 방법
│   ├── CASE_STUDIES.md       CWE별 결과와 성공·실패 사례
│   ├── FINAL_REPORT.md       최종 보고서 (2회 반복 평균, 이전·최종 결과 비교)
│   ├── LABEL_REVIEW.md       FP 패치 코드의 정답 라벨 재검토
│   ├── team_plan.pdf         팀 계획
│   └── dataset_cwe_analysis.pdf  8개 CWE 취약·패치 분석
├── sta_common/               공통 모듈 (모델 설정, call_llm, baseline, 데이터, 지표)
├── methods/
│   ├── m1_prompt_engineering/
│   │   ├── run_method1_g4r.py       G4R 실행 (공통 비교표의 M1)
│   │   ├── run_method1_s1r.py       S1R ablation 실행
│   │   ├── run_method1.py           원본 키트 어댑터용 (promptbench 필요, 현재 미사용)
│   │   └── gpt_handoff_20261124/    GPT 모델 프롬프트 실험 인계본 (참고용)
│   ├── m2_llm_verification/Method2.ipynb
│   └── m3_ast_verification/
│       ├── ast_evidence.py          정적 근거 추출
│       ├── ast_verify.py            근거 기반 보고서 검증
│       ├── run_method3.py           실행 스크립트
│       ├── AST_v2.py                v2 검증 로직 (독립 분석 + 교차 검증)
│       ├── run_method3b.py          v2 실행 스크립트
│       └── method3_colab_original.ipynb  원본 노트북
├── results/
│   ├── m1_prompt_engineering/ m2_llm_verification/ m3_ast_verification/   기법별 결과
│   ├── integrated/           통합 지표 (scripts/evaluate_all.py 출력)
│   └── legacy/               다른 모델·오류 상태의 과거 결과 (직접 비교 금지)
└── scripts/evaluate_all.py   모든 기법 결과 통합
```

## 실행 방법

Python 3.10 이상(Colab 기본 환경)을 기준으로 합니다.

```bash
pip install -r requirements.txt
export GEMINI_API_KEY=...        # Colab에서는 Secrets에 등록

python methods/m3_ast_verification/run_method3.py        # 중단되면 다시 실행해 이어서 진행
python methods/m3_ast_verification/run_method3b.py       # v2, 약 96회 호출
python methods/m1_prompt_engineering/run_method1_g4r.py
python methods/m1_prompt_engineering/run_method1_s1r.py
python scripts/evaluate_all.py                            # results/integrated/ 갱신
python scripts/run_repeats.py --run 2                     # 반복 실행 (results/repeats/r2/)
python scripts/summarize_repeats.py                       # 반복 평균·범위
```

Colab에서는 `!git clone <저장소 URL>` 후 `%cd <저장소>`에서 같은 명령을 `!`로 실행합니다. Method2는 `methods/m2_llm_verification/Method2.ipynb`를 열어 실행합니다.

- 모든 LLM 호출은 `sta_common.llm.call_llm`을 거칩니다. 무료 한도에 맞춰 요청 간격(기본 6초)을 두고, 429가 나면 저장 후 중단합니다.
- 결과 파일은 한 건마다 저장되므로 같은 명령으로 이어서 실행할 수 있습니다. 처음부터 다시 하려면 `--new`를 붙입니다.
- API 오류와 형식 오류는 Safe로 바꾸지 않고 보류로 남깁니다.

## 남은 작업

1. **M1:** 공통 비교표의 M1은 G4R로 확정했습니다(이슈 #2). 원본 키트 어댑터는 판정을 먼저 쓰는 스키마를 고정으로 불러오고 저장소에 없는 `fewshot.json`을 요구하므로 사용하지 않습니다. `gpt_handoff_20261124/`는 Gemini 비교표와 분리한 참고 자료입니다.
2. **사례 분석:** [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md)에 CWE별 결과와 사례를 정리했습니다. 담당별 후속 작업은 GitHub Issues에서 관리합니다.
3. **반복 실행:** 계획은 3회였지만 Gemini 무료 등급의 일일 요청 한도 때문에 모든 기법을 **2회**로 통일했습니다(이유는 [FINAL_REPORT.md](docs/FINAL_REPORT.md) 1절). 중단된 3회차의 부분 결과는 삭제했습니다.

## 협업 규칙

- `main`에 직접 push하지 않고 기법별 브랜치(예: `m3-rerun`)에서 작업한 뒤 Pull Request로 합칩니다.
- `baseline/`과 `data/`는 바꾸지 않습니다. 바꿔야 하면 팀 전체가 합의하고 모든 기법을 다시 실행합니다.
- 결과 CSV는 [docs/RESULT_FORMAT.md](docs/RESULT_FORMAT.md) 형식을 따르고 `results/<기법>/`에 커밋합니다.
- API 키는 커밋하지 않습니다. `.env`는 `.gitignore`에 포함되어 있습니다.
