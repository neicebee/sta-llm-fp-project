# SecLLMHolmes 프롬프트 실험 팀 인계

HC48과 RW30에서 `gpt-5.4-mini-2026-03-17` 및 `gpt-6.2-astra`를 사용한 실측 실행 **8개**를 정리했습니다. 저장된 평가 **2,448건**은 이진 판정 2,373건, 보류 72건, 형식 오류 3건으로 구성됩니다. 기존 API 호출은 **2,592회**입니다. 이 인계본은 저장 자료로 오프라인에서 제작했습니다.

HC48의 mini G4는 판정 마지막 조건에서 조건부 오탐과 전체 탐지율이 함께 낮아졌습니다. RW30에서도 탐지율과 오탐률은 보류 및 이진 판정의 분모와 함께 해석해야 합니다. 주요 수치와 코드 근거는 [종합 보고서](01_report_and_slides/report.md)에서 확인할 수 있습니다.

## 디렉터리 구성

| 경로 | 자료 |
| --- | --- |
| `01_report_and_slides/` | 종합 보고서, 9장 발표 개요와 예상 질문 및 답변, 7시트 Excel 워크북, 200 DPI PNG 차트 4종 |
| `02_analysis_tables/` | 전체 조건표, HC48·RW30 표본 비교, 인용 품질, 토큰·비용, 상세 사례 CSV, 구조화 집계, 실행별 `views/` |
| `03_exports_for_verification/` | 검증용 원보고서 9종의 `reports.jsonl`과 `metadata.json`, 결합 규칙 및 사용 안내 |
| `04_prompts_schemas_and_docs/` | `prompts/` 전략 및 CWE 정의, `schemas/` 출력 계약, `configs/` 실행 설정, `integrations/` Colab 연동 참고자료, `docs/` 실험 기준 및 데이터 품질 메모 |

## 담당별 활용 안내

- **발표·전체 통합 담당**은 `01_report_and_slides/`의 발표 자료를 사용하고 `02_analysis_tables/`에서 조건별 수치, 분모, 사례를 대조합니다. [발표 개요 및 Q&A](01_report_and_slides/presentation_cheat_sheet.md) · [발표 워크북](01_report_and_slides/발표용_종합결과표_20261124.xlsx) · [전체 조건표](02_analysis_tables/master_matrix.csv)
- **LLM 보고서 재검증 담당**은 `03_exports_for_verification/`의 `gpt54mini_verdict_last_s1`, `gpt62astra_high_hc48_s1`, `gpt62astra_high_rw_cve_s1` 중 대상 데이터와 모델에 맞는 기준선을 선택합니다. `generation_record_id`로 검증 결과를 결합하고, 검증 후 판정과 근거는 별도 필드에 보존합니다. 원판정은 덮어쓰지 않습니다. [검증용 내보내기 안내](03_exports_for_verification/README.md)
- **AST 기반 코드 검증 담당**은 동일한 내보내기의 `code`, `assessment.evidence`, `evidence_flags`, `input_sha256`을 사용합니다. `language == "C"`로 HC48의 고유 C 파일 36개와 RW30의 C 파일 30개를 선택합니다. 같은 코드 매칭은 데이터셋별 `sample_id`와 `input_sha256`을 대조하고, 검증 결과는 회차별 `generation_record_id`에 연결합니다. LLM·AST 비교는 같은 기준선의 같은 C 기록을 사용하며, 파싱 불가 또는 외부 문맥 부재는 보류·오류로 유지합니다.
- **데이터셋·취약점 분석 담당**은 `s028~s030`의 검사 범위, `s022~s024`의 할당 결과 검사, `s036`의 길이 경계를 불완전 패치 가능성의 검토 항목으로 확인합니다. [상세 사례](02_analysis_tables/deep_case_studies.csv) · [HC48 표본 비교](02_analysis_tables/hc48_sample_comparison.csv) · [RW30 CVE 비교](02_analysis_tables/rw30_cve_comparison.csv) · [데이터 품질 메모](04_prompts_schemas_and_docs/docs/QUALITY_NOTES.md)

## 채점 및 비교 기준

원본 참조 라벨을 유지하며, 패치 라벨은 프로그램 전체의 안전성을 보증하지 않습니다. `UNKNOWN`과 오류는 보존하고 `NOT_VULNERABLE`로 변환하지 않습니다. 조건부 FPR·탐지율은 전체 탐지율·Coverage 및 보류·오류 건수와 함께 제시합니다. 프롬프트 효과는 동일 모델·데이터·출력 계약의 비교에서 해석하며, 다른 모델의 수치를 단순 차감해 개선 폭으로 보고하지 않습니다. `gpt-6.2-astra` 비용 단가는 미확인입니다. [구조화 집계](02_analysis_tables/summary.json)
