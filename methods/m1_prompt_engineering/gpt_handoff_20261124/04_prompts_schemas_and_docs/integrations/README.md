# 팀 Colab과 연결하는 작은 어댑터

독립 GPT 실험은 기존 `run.py`와 모델 설정으로 진행한다. 이 폴더는 팀 노트북에 이미 있는 `call_llm(prompt: str) -> str`을 재사용하고 싶을 때만 사용한다. 모델과 키를 선택하거나 바꾸지 않으며 import/configure 시 모델을 호출하지 않는다.

## 바뀌는 비교 과제

기존 팀 일반 프롬프트는 코드 전체의 보안 취약점을 묻고, 첫 줄에 Vulnerable 또는 Safe를 요구한다. 이 프롬프트는 전달받은 cwe/lang을 사용하지 않는다. 원문은 `ORIGINAL_TEAM_BASELINE_TEMPLATE`에 참고용으로만 보존했다.

이 어댑터의 baseline은 **목표 CWE를 지정하는 S1 응용**, 개선 조건은 선택한 registry 전략이다. 두 조건 모두 같은 JSON 계약과 보류 정책을 사용한다. 따라서 **baseline과 개선 함수 둘 다 교체하고 새로 측정해야 한다.** 예전 광범위 질문의 baseline 점수와 새 목표-CWE 개선 점수를 직접 비교하지 않는다. 모델·데이터·전처리도 같게 맞춘다.

노트북 함수가 문자열 하나만 받으므로 kit의 system/user/assistant 메시지를 순서가 고정된 역할 표시 블록으로 합친다. 이는 실제 API의 native system 역할이나 schema 강제 기능과 동일하지 않다. 최종 JSON 규격은 문자열로 안내하고 반환 후 kit parser로 검증한다. 이 경로의 결과는 `team_call_llm_single_string_role_blocks_v1` 전송 방식으로 표시하며 기본 REST runner의 결과와 구분한다.

## 노트북에서 함수 연결

압축을 푼 키트 폴더를 Python 경로에 추가한다. 아래 `KIT_ROOT`는 실제 경로로 바꾼다. 기존 노트북의 `call_llm`은 키를 안전하게 읽도록 구성한 함수여야 한다. 이 어댑터에는 키가 들어 있지 않다.

```python
from pathlib import Path
import sys

KIT_ROOT = Path("/content/secllmholmes_codex_kit")
sys.path.insert(0, str(KIT_ROOT))

from integrations.team_colab_adapter import configure_adapter, evaluate_method

adapter = configure_adapter(
    call_llm,
    strategy_id="G4",
    project_root=KIT_ROOT,
    max_calls=1300,
)
run_baseline = adapter.run_baseline
run_method1_prompt = adapter.run_method1_prompt
```

함수 호출 모양은 팀 함수와 같다.

```python
prediction, raw_reply = run_method1_prompt(code, cwe="CWE-476", lang="C")
```

이 호출은 실제 `call_llm`을 실행한다. 성공한 이진 판정에서만 `(bool, 원문 문자열)`을 반환한다. 목표 CWE가 없으면 호출 전에 오류로 처리한다. 알려진 8 CWE에서는 lang 생략 시 키트의 언어 매핑을 사용한다.

G4 외에도 21개 registry 전략을 선택할 수 있다. R3를 선택하면 같은 코드에서 **실제로 4번 호출**하며 앞선 응답을 후속 문자열에 포함한다. 이를 한 번의 지시로 몰래 줄이지 않는다. 다른 샘플에는 이전 대화가 넘어가지 않는다.

## 기존 bool 파서를 그대로 쓰지 말 것

팀 helper가 예외를 모두 소진한 뒤 `ERROR`를 반환하는 경우가 있다. 그 문자열에 기존 `parse_prediction`을 적용해서 False로 만들면 호출 실패가 안전 판정에 섞인다.

어댑터는 `ERROR`, 빈 응답, 잘못된 JSON, 보류, 명시적 거부를 **UnresolvedAssessment**로 발생시킨다. 따라서 기존 루프가 이를 처리하지 않으면 안전하게 중단한다. 예외의 `.status`, `.raw`, `.stage`, `.stage_responses`에서 상태와 받은 원문을 확인할 수 있다. 일반 문장형 거부처럼 확실히 식별할 수 없는 응답도 JSON 검증 실패가 되어 False로 변하지 않는다.

`UNKNOWN`은 예외이지만 검증된 JSON을 함께 보존한다. 아래 안전 평가기는 이를 오류 대신 U_pos/U_neg로 세고, prediction은 None으로 둔다. 없는 코드 인용은 기존 parser처럼 verdict를 보존하고 evidence_flags를 붙인다.

## DataFrame을 안전하게 평가

공유 노트북에서 확인한 표는 `df_bench`이며 `code`, `cwe`, `language`, `ground_truth` 열을 사용한다. 아래 연결 예시는 그 이름에 맞췄다. 다른 표를 쓰면 인자를 맞춘다. 정답은 bool 또는 0/1이어야 하며, 문자열 Safe/Vulnerable이면 먼저 명시적인 매핑을 만든다.

```python
baseline_df, baseline_metrics = evaluate_method(
    df_bench,
    run_baseline,
    code_column="code",
    cwe_column="cwe",
    language_column="language",
    label_column="ground_truth",
    mode="live",  # 실제 모델 연결일 때만 live
)
method_df, method_metrics = evaluate_method(
    df_bench,
    run_method1_prompt,
    code_column="code",
    cwe_column="cwe",
    language_column="language",
    label_column="ground_truth",
    mode="live",
)

display(baseline_metrics["groups"])
display(method_metrics["groups"])
display(method_df[["prompt_prediction", "prompt_status", "prompt_raw_text"]])
```

원래 DataFrame은 수정하지 않는다. 반환 사본에 prediction, 원응답, 파싱 결과, 근거 플래그, 단계별 응답 등을 `prompt_` 접두어로 추가한다. 보류·오류에서 prediction=None을 유지한다. `fillna(False)`, `astype(bool)`로 바꾸지 않는다. 모든 입력 행을 분모에 유지하며 조건부 FPR/Recall, 전체 탐지율, Coverage, 보류·오류 수를 함께 반환한다.

`evaluate_method` 안에서만 pandas를 import한다. 표준 라이브러리만 쓰려면 다음처럼 `evaluate_records`를 사용한다.

```python
from integrations.team_colab_adapter import evaluate_records

records, metrics = evaluate_records(
    [{"sample_id": "case-001", "code": code,
      "target_cwe": "CWE-476", "language": "C", "label": 1}],
    run_method1_prompt,
    mode="live",
)
```

위 label은 입력 형식을 설명하기 위한 값이다. 실험에서는 데이터 담당이 검수한 실제 label을 사용한다. label, sample_id, 경로, 정답 해설은 모델에 전달하지 않는다. few-shot 조건에서는 전체 선택 코드와 예시의 중복을 먼저 점검한다.

## 호출량과 기록 범위

`max_calls`는 어댑터가 `call_llm`을 부르는 횟수의 상한이다. `adapter.calls_used`로 확인한다. **call_llm 내부의 재시도 횟수·실제 API 요청 수·토큰·금액은 이 문자열 인터페이스로 알 수 없다.** 안전 평가기에서도 api_calls를 0으로 추정하지 않고 None으로 둔다. 공급자 사용량과 금액 한도는 노트북 helper에서 별도로 기록·제한한다.

이 어댑터는 자체 재시도·연속 API 오류 중단·디스크 재개 기능을 추가하지 않는다. 안전 평가기는 오류를 별도로 남기지만 입력 행 평가를 계속하므로, quota 문제를 해결한 뒤 연결하고 helper 쪽에서 호출 한도를 관리한다. 실제 비교 원자료와 비용·재개까지 안정적으로 관리하려면 기본 kit runner를 사용한다. 노트북에서는 반환 DataFrame/records/metrics를 별도로 저장하고 모델 ID·실행 설정·전송 방식도 함께 남긴다. `adapter.last_assessment`는 마지막 성공/보류의 전체 파싱 결과와 단계별 응답만 보관한다.

동일 adapter를 순차 사용하면 baseline과 개선 호출이 같은 호출 상한을 공유한다. 48개에서 S1과 G4 각각 1회면 96회 호출이지만, 여러 전략·R3·반복을 포함하면 계획을 다시 계산한다. 상한 도달도 안전 판정으로 바꾸지 않고 미해결 상태로 보존한다.
