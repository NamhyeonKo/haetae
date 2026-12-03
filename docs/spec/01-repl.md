# 01. REPL (대화형 CLI)

## 목적
Codex CLI처럼 프롬프트에서 명령 또는 자연어를 받는다.

## 인터페이스
```
$ ./haetae [--trace] [--think] [--log <authlog 경로>] [-c | --resume [id]]
haetae v0.1 — 서버 보안 분석 CLI. /help 로 명령 보기
haetae> /suid /usr/bin          # 내장 명령 직접 실행
haetae> 최근에 뚫린 흔적 있어?   # '/'로 시작 안 하면 AI 모드 (03)
```

| 명령 | 동작 |
|---|---|
| `/help` | 명령 목록 |
| `/<도구> [인자]` (16개, tools/README) , `/scan` | 도구 실행 (04 경유), 세션에 기록 |
| `/report` | 현재 세션 결과 저장 (06) |
| `/cost` | 세션 토큰·비용 (02) |
| `/sessions` `/resume <id>` `/new` `/history` `/compact` | 세션 (06) |
| `/think [on\|off]` | 생각 모드 (03) |
| `/exit`, Ctrl+D | 종료 (비용 요약 출력) |

## 동작
1. 시작 시 `tcgetattr`로 원래 터미널 설정 저장, `atexit`로 복구 등록.
2. 입력은 raw 모드(`tcsetattr`, `ICANON`·`ECHO` 끔)에서 직접 처리: 백스페이스, ↑↓ 히스토리(최근 50개), Enter.
   - `isatty(STDIN_FILENO)`가 거짓이면(파이프 입력) raw 모드 생략, `fgets`로 줄 단위.
3. 줄 앞뒤 공백 제거 → 빈 줄 무시 → `/`로 시작하면 명령 테이블 검색, 아니면 `harness_ask()`.
4. AI 처리 중에는 `poll()`로 stdin과 LLM pipe를 같이 감시 (Ctrl+C 입력 감지용).

## Ctrl+C
- `sigaction(SIGINT)` 핸들러는 `volatile sig_atomic_t cancel_flag = 1`만 설정.
- 대기 중(프롬프트)이면 줄 비우고 새 프롬프트.
- 분석 중이면 실행 중인 도구 자식·LLM 요청을 `kill(pid, SIGTERM)` → `^C 분석 취소` 출력 후 프롬프트 복귀. **CLI는 종료되지 않음**.

## 시스템 콜
`tcgetattr/tcsetattr`, `sigaction`, `poll`, `read`, `write`, `atexit`, `isatty`

## 완료 기준
- [ ] `/help`, `/exit`, Ctrl+D 동작
- [ ] 알 수 없는 명령 → `haetae: unknown command: /foo (try /help)`
- [ ] ↑ 키로 이전 명령 불러오기
- [ ] `echo "/users" | ./haetae` 처럼 파이프 입력도 동작
- [ ] 분석 중 Ctrl+C → 프롬프트 복귀, 터미널 깨지지 않음
