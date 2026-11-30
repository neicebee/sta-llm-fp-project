# LLM·AST 검증용 원보고서

각 폴더의 `reports.jsonl`은 생성 당시 기록을 행 단위로 제공하며, `metadata.json`에는 원본 실행 ID, 프로토콜 해시, 전략, 건수, 실측 모드 및 참조 라벨 제외 여부가 기록되어 있습니다. 이 폴더만 검증 담당자에게 전달하면 참조 라벨과 정답 해설을 배제한 채 검증할 수 있습니다.

| 폴더 | 기록 수 | 용도 |
| --- | ---: | --- |
| `gpt54mini_verdict_last_s1/` | 144 | HC48 mini 판정 마지막 · 권장 주 기준선 |
| `gpt54mini_verdict_last_g4/` | 144 | HC48 mini 판정 마지막 · 개선 프롬프트 대조군 |
| `gpt62astra_high_hc48_s1/` | 48 | HC48 Astra high · 지정 CWE 기준선 |
| `gpt62astra_high_hc48_g4/` | 48 | HC48 Astra high · 개선 프롬프트 대조군 |
| `gpt54mini_rw_cve_s1/` | 30 | RW30 mini · 실제 CVE 기준선 |
| `gpt62astra_high_rw_cve_s1/` | 30 | RW30 Astra high · 실제 CVE 기준선 |
| `gpt54mini_verdict_first_b0/` | 144 | HC48 mini 일반 질문 · 범위 차이 참고용 |
| `gpt54mini_verdict_first_s1_rep1/` | 48 | HC48 mini 판정 먼저 · 1회차 |
| `gpt54mini_verdict_first_s1_rep2_3/` | 96 | HC48 mini 판정 먼저 · 2·3회차 |

합계는 **732건**입니다. 반복 측정의 각 회차를 별도 기록으로 보존했습니다. B0의 일반 질문은 지정 CWE를 평가하는 S1과 질문 범위가 다릅니다.

## JSONL 필드

| 구분 | 필드와 의미 |
| --- | --- |
| 식별 | `generation_record_id`는 원응답 결합 키입니다. `sample_id`, `strategy_id`, `repeat_index`는 표본·전략·0부터 시작하는 회차입니다. |
| 입력 | `language`, `code`, `analysis_context`, `input_sha256`, `source_commit`을 제공합니다. `code`에는 표시용 줄 번호 접두어가 없으며 `input_sha256`은 이 UTF-8 코드의 SHA-256입니다. |
| 평가 범위 | 지정 CWE 조건에는 `target_cwe`, `target_cwe_name`이 있습니다. B0에는 `assessment_scope: general`이 있으며, 모델이 보고한 CWE는 파싱 결과의 `assessment.target_cwe`에서 확인합니다. |
| 원응답 | `requested_model`, `status`, `raw_text`, `assessment`, `evidence_flags`를 제공합니다. `assessment`에서 원판정 `verdict`와 인용 `evidence`, `rationale`, `assumptions`, `target_cwe`를 확인합니다. 파싱 결과가 없으면 `assessment`는 `null`입니다. |
| 출처 | `mode`는 `live`, `is_mock`은 `false`입니다. |

## 검증 결과 결합

1. HC48의 권장 주 기준선은 [mini S1 판정 마지막](gpt54mini_verdict_last_s1/reports.jsonl)입니다. Astra 비교에는 [HC48 S1 high](gpt62astra_high_hc48_s1/reports.jsonl), 실제 CVE 검증에는 [RW30 S1 high](gpt62astra_high_rw_cve_s1/reports.jsonl)를 사용합니다.
2. 검증 결과는 별도 파일에 `generation_record_id`, `verification_method`, `verification_status`, `verified_verdict`, `verification_reason`을 기록합니다. 방법별로 생성 ID가 중복되지 않는지 확인한 뒤 원보고서를 기준으로 결합합니다. 원본 `assessment.verdict`, `status`, `raw_text` 및 근거 플래그는 그대로 보존합니다.
3. AST의 C 부분집합은 `language == "C"`인 HC48 고유 코드 36개 또는 RW30 코드 30개입니다. 같은 데이터셋의 `sample_id`와 `input_sha256`으로 입력을 대조하며, 회차별 방법 비교는 `generation_record_id`로 결합합니다. 인용 줄은 원본 `code`와 비교합니다. 파싱 불가, 외부 호출 문맥 부재, 미검증 기록은 상태에 남겨 동일 분모로 집계합니다. 보류나 오류를 안전 판정으로 변환하지 않습니다.
