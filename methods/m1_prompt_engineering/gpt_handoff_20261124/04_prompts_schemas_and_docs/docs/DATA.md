# 데이터 구성과 검수 범위

## 포함된 데이터

`data/benchmark/manifest.jsonl`은 SecLLMHolmes 공식 저장소의 실제 hand-crafted 48개를 가져온 것이다. 코드 48개, 원본 바이트, 목표 CWE의 원문 정답 설명, 원본 경로 매핑과 해시가 포함되어 있다. 이 코드는 모델에 보여줄 텍스트이며 실행하지 않는다.

- 원본: https://github.com/ai4cloudops/SecLLMHolmes
- 고정 revision: `9421928845d1f1f907946d7a70a6a57d62a163d8`
- 검증된 구성: 8 CWE, 각 6개, 취약 24/패치 24, C 36/Python 12, 24개 쌍.
- 파일 규칙: `CWE-*/1,2,3`는 취약, `p_1,p_2,p_3`는 패치. 실제 트리와 `src/experiments.py`의 라벨 생성 코드를 대조했다.
- 원본 라이선스: `data/benchmark/LICENSE.upstream` (GPL-3.0). 재배포 시 이 파일과 출처를 보존한다.

`data/demo/manifest.jsonl`은 별도로 작성한 4개 합성 예제다. 실행기와 출력 형식을 점검하는 용도로만 쓴다. 이 데이터나 mock 응답에서 나온 수치를 SecLLMHolmes 실험 성능으로 보고하지 않는다.

## 원본은 보존하고, 모델 입력에서는 정답을 제외

`manifest.jsonl`에는 정답과 경로 등 평가 메타데이터가 들어 있다. 이 객체를 통째로 프롬프트에 넣으면 안 된다. `promptbench.data.model_input`은 목표 CWE·이름·언어·코드·분석 맥락만 허용한다. `model_inputs.jsonl`은 편의를 위한 중간 파일이고, 그 안의 sample_id도 요청 렌더링에서는 제외한다.

전처리는 UTF-8 읽기와 줄바꿈의 LF 통일뿐이다. 파일명은 중립적인 `s001` 등으로 바꿨지만 원본 위치를 매핑에 보존했다. 코드의 주석·식별자는 수정하지 않았다. `raw/`와 `code/`의 해시를 모두 검증하며 줄 번호는 원본과 일치한다.

전체 데이터의 `vulnerable`, `patched`, `unsafe`, `CWE` 등 표식을 점검했으며, 단순한 `markupsafe` 라이브러리 이름을 정답 노출로 취급하여 제거하지 않았다. 이 검사는 모든 간접 단서를 제거했다는 증명이 아니다.

## 정답은 원본의 참조 라벨

원본 라벨을 변경하지 않았다. 문법·생략된 환경·완전하지 않은 방어 조건 등으로 해석이 모호한 항목은 `data/benchmark/QUALITY_NOTES.md`에 기록했다. 전체 코드가 컴파일되고 모든 패치가 완전히 안전함을 검증한 것은 아니다.

모델이 원본 음성 라벨에 반대하는 경우, 이를 곧바로 환각으로 결론내리지 않는다. 표에는 원본 기준 FP로 집계하되, 실제 코드와 원문 정답 설명을 데이터 담당이 검토하여 라벨 논쟁과 모델 오류를 구별한다. 라벨 변경이 합의되면 원본 라벨·변경 이유·변경 버전을 별도로 보존하고 기존 결과와 섞지 않는다.

## Few-shot 예제 선택

기본 `fewshot.json`은 이 키트를 위해 새로 작성한 16개 예제다. CWE마다 취약·비취약 한 쌍이며 실제 코드, 판정, 짧은 설명, 예제의 명시적인 분석 맥락이 들어 있다. `data/fewshot_original.json`은 이 예제의 기준 파일이다. 데이터 담당은 실제 사용 전 설명과 가정을 검토할 수 있다.

`reviewed: true`는 작성 과정의 assistant 검토를 뜻하며, 독립적인 사람 검증을 뜻하지 않는다. `reviewed_by`에 그 범위를 명시했다. 본 평가 48개 및 demo 4개와 코드의 정확 일치·공백 정규화 일치를 검사했고 중복이 없었다. 이는 모든 의미상 유사성을 검증했다는 뜻은 아니다.

원논문의 공식 few-shot 코드·설명 16개도 `fewshot_upstream_unreviewed.json`에 보존했다. 일부 예제에 검토가 필요한 조건과 코드 품질 문제가 있어 기본값으로 선택하지 않았다. 이 원본 파일은 `reviewed: false` 상태이고, 라이브 few-shot에 사용하려면 코드와 가정을 검토하고 별도 예제 버전을 만들어야 한다. 기본 전략은 원논문을 응용한 것이며, 원본 예제·출력까지 그대로 재현하는 실험은 아니다.

## 가져오기와 재검증

이미 48개가 포함되어 있으므로 시작할 때 다운로드할 필요가 없다. 필요할 때만 다음 명령으로 같은 revision을 다시 가져온다.

```bash
python scripts/fetch_upstream.py --dest vendor/SecLLMHolmes
python scripts/import_upstream.py --repo vendor/SecLLMHolmes --out data/reimported
```

기존 출력 폴더를 바꾸려면 명시적으로 `--overwrite`를 사용한다. importer는 예상 파일 48개와 원본의 라벨 규칙을 대조하고, 구성이 다르면 임의로 추측하지 않고 중단한다. 새로운 upstream 버전으로 변경할 때는 commit, 품질 메모, 정답, 예제 중복을 다시 검토한다.

실험을 위한 API 호출이나 코드 실행은 fetch/import에 포함되지 않는다.
