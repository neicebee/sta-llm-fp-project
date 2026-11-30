# 프롬프트 수정 위치

- `registry.json`: 실행할 전략의 이름, 역할, 검토 방식, 정의·예시 사용, 추가 지시를 관리한다.
- `cwe_definitions.json`: 정의를 제공하는 D 계열에서 사용할 짧은 요약과 출처다.
- 공통 출력·메시지 조합: `promptbench/prompts.py`의 `COMMON_SYSTEM`, `REVIEW_INSTRUCTIONS`, `ADDITIONS`.
- 결과 JSON 구조: `schemas/assessment.schema.json`.

조건을 추가할 때 기존 registry 항목을 복사하고 새 `id`를 지정한다. `extra_instruction` 문자열을 추가하면 그 조건에만 지시가 붙는다. 설정에서 선택한 ID만 실행하므로 21개에 대한 하드코딩된 상한은 없다.

단일 요청 조건은 `mode: single`, `calls_per_sample: 1`이다. 네 단계 대화 조건은 `mode: four_stage`, `calls_per_sample: 4`이다. 다른 대화 구조를 추가하려면 renderer와 실제 호출 수 계산도 함께 확장한다.

기존 3종 계획의 대응은 P0 → S1, P1 → R2, P2 → G4다. 결과에는 실제 registry ID를 사용한다.

few-shot 예시와 평가 코드는 서로 독립이어야 한다. 실제 예시의 가정도 모델 입력에 포함한다. 출처·라벨 메타데이터는 renderer의 허용 목록 밖에 두며, 평가 샘플의 정답은 절대로 보내지 않는다.
