# 02. LLM 헬퍼

## 목적
OpenAI 통신을 **별도 자식 프로세스**로 분리한다 (W14 실습 구조). 메인은 pipe로만 대화.

## 구성
- `llm_helper` (별도 C 실행파일, libcurl + json-c). 수업 실습 `openai_chat.c`와 같은 **OpenAI Responses API**(`/v1/responses`) 사용. 메인이 시작 시 1회 `fork` + `execl`로 띄우고 종료 시 회수.
- 메인 ↔ 헬퍼: **pipe 2개**. 자식에서 `dup2`로 stdin/stdout에 연결.

## pipe 프로토콜 (줄 단위 텍스트)
메인 → 헬퍼 (요청 1건):
```
@@ROLE system
<여러 줄 내용>
@@ROLE user
<여러 줄 내용>
@@ROLE assistant
...
<<<SEND>>>
```
헬퍼 → 메인 (응답 1건):
```
@@USAGE <입력토큰> <출력토큰>
<응답 내용 여러 줄>
<<<END>>>
```
오류 시: `@@ERROR <메시지>` 다음 `<<<END>>>`.
- 헬퍼는 **상태 없음**. 대화 기록은 메인(03)이 들고 매번 전체를 보냄.

## 헬퍼 동작
1. `getenv("OPENAI_API_KEY")` 없으면 매 요청 `@@ERROR no api key`.
2. 요청을 JSON(`model`, `input`=messages, `max_output_tokens`=2000, `reasoning.effort`=low, `store`=false)으로 만들어 HTTPS POST. 모델명은 환경변수 `HAETAE_MODEL`, 기본 `gpt-6-luna`.
3. 응답 JSON에서 내용과 usage 토큰 추출 → 위 형식으로 stdout에 쓰고 `fflush`.
4. curl 타임아웃 30초. URL은 `OPENAI_RESPONSES_URL`로 바꿀 수 있음(테스트용 목 서버).

## 메인 쪽 (`llm.c`)
- `llm_request(msgs[], n, out, outsz, &usage)`: 요청 쓰기 → `<<<END>>>`까지 읽기. `alarm(40)`으로 이중 타임아웃.
- **마스킹** (전송 직전): IPv4 마지막 옥텟 `x.x.x.***`, `/home/<user>` → `/home/<u***>`. 원본↔마스킹 매핑은 메모리에만 두고 출력 시 되돌림.
- **비용**: 세션 누적 입력/출력 토큰 × 단가($0.10 / $0.50 per 1M) → `/cost`, 종료 시 출력.
- **폴백**: `@@ERROR`, 타임아웃, 헬퍼 사망(`waitpid` WNOHANG로 확인) 시 `[AI 사용 불가] 점검 결과만 표시합니다` 후 도구 결과를 그대로 출력. 헬퍼 재시작 1회 시도.

## 시스템 콜
`pipe`, `fork`, `execl`, `dup2`, `close`, `read`, `write`, `waitpid`, `alarm`, `kill`, `getenv`

## 완료 기준
- [ ] "hello" 요청 → 응답과 토큰 수 수신
- [ ] 키 없이 실행 → 폴백 메시지, CLI 계속 동작
- [ ] 네트워크 차단 상태 → 40초 안에 폴백
- [ ] 마스킹 전/후 비교 로그 (`--trace`)
- [ ] `/cost` 값이 usage 합과 일치
