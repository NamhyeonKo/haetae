# 07. 웹 백엔드 (`--serve`)

## 목적
React 대시보드에 데이터와 점검 실행을 제공. **백엔드는 C** (공지 11/26).

## 실행
`./haetae --serve [포트]` (기본 8787, **127.0.0.1에만 bind**). 포그라운드 실행, Ctrl+C로 종료.
- `HAETAE_BIND=0.0.0.0`: Docker 컨테이너 밖 브라우저에서 볼 때만. 인증이 없으므로 시작 시 경고를 출력하고, 호스트 쪽은 `-p 127.0.0.1:8787:8787`로 Mac 로컬에만 연다.

## API
| 메서드 | 경로 | 동작 |
|---|---|---|
| GET | `/api/status` | `{host, version, ai, demo_root, running}` |
| GET | `/api/tools` | 도구 목록 `[{name, help, noargs}]` (UI 도구 패널) |
| GET | `/api/sessions` | 세션 목록 `[{id, started, updated, title, risk, questions, tools, usd}]` |
| GET | `/api/sessions/<id>` | `{id, running, entries:[세션 파일의 모든 줄]}`. id는 `[0-9-]`만 (경로 조작 차단) |
| POST | `/api/ask` | `{question, session?, think?}` → **즉시** `{session}` 반환, 분석은 작업 스레드. 이미 분석 중이면 409. FIX는 실행하지 않고 제안만 |
| POST | `/api/run` | `{tool, args, session?}` → 실행 + 세션에 `by:user` 기록 (세션 없으면 새로). 허용 목록(03)과 같은 검증 |
| GET | `/api/reports[/<id>]` | 보고서 목록·원문 |

- **실시간 진행 표시 = 세션 파일 다시 읽기**: UI가 분석 중 0.7초마다 `GET /api/sessions/<id>`. 하네스가 도구 호출마다 줄을 추가하므로 별도 스트리밍(SSE) 없이 진행 상황이 보인다.
- 응답 헤더: `Content-Type: application/json`, 개발용 `Access-Control-Allow-Origin: http://localhost:5173`.
- 요청 본문 최대 8KB, 넘으면 413.
- `HAETAE_BIND=0.0.0.0`: Docker 컨테이너 밖 브라우저에서 볼 때만. 인증이 없으므로 시작 시 경고, 호스트는 `-p 127.0.0.1:8787:8787`.

## 구조
- 메인 스레드: `socket` → `bind` → `listen` → `accept` 루프.
- 연결마다 `pthread_create` + `pthread_detach`. 도구 실행기·LLM 헬퍼는 1개라 실행은 `run_mu`로 직렬화, 진행 중 세션 id는 `state_mu`로 보호. `/api/ask`는 별도 작업 스레드(detach).
- 시그널: 메인 스레드만 SIGINT, 실행 중인 스레드만 SIGALRM을 받도록 `pthread_sigmask`.
- 소켓 함수는 **교안 외 → 20개 카운트 제외**. 카운트되는 것: `pthread_create`, `pthread_detach`, `pthread_mutex_*`, `sigaction`(SIGPIPE 무시), `opendir`, `open/read`.

## 완료 기준
- [ ] `curl localhost:8787/api/status` 응답
- [ ] `/api/reports/../../etc/passwd` → 400
- [x] 동시에 `/api/ask` 2개 → 두 번째 409, 서버 안 죽음
- [x] 분석 중 세션 조회 → running=true, 도구 줄이 실시간으로 늘어남
