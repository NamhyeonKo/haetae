# 00. 개요와 공통 규칙

## 제약 (과제 스펙·공지)
- Ubuntu 24.04에서 `make`로 빌드·실행. **백엔드 전부 C** (파이썬 금지). 프론트만 React 허용.
- 교안 시스템 콜·함수 20개+ **실제 호출**. LLM은 제공 모델(`gpt-6-luna`).
- API 키는 **환경변수 `OPENAI_API_KEY`로만**. 소스·tar에 키 금지.

## 폴더 구조
```
haetae/
 ├─ AGENTS.md            # Codex 지침
 ├─ Makefile
 ├─ README.md / README.ko.md
 ├─ include/             # *.h
 ├─ src/
 │   ├─ main.c           # 인자 처리 (--trace, --serve, --log <path>)
 │   ├─ repl.c           # 01
 │   ├─ llm.c            # 02 (메인 쪽: 헬퍼 실행·통신)
 │   ├─ harness.c        # 03
 │   ├─ runner.c         # 04
 │   ├─ report.c         # 06
 │   ├─ http.c           # 07
 │   ├─ trace.c, util.c  # 공통
 │   └─ tools/           # perm.c suid.c users.c authlog.c procs.c ports.c hash.c
 ├─ helper/llm_helper.c  # 02 (별도 실행파일, libcurl)
 ├─ frontend/            # 08 (React)
 ├─ demo/                # 09
 └─ docs/spec/
```

## 빌드
- `make` → `haetae`, `llm_helper` 생성. `make clean`, `make demo-env`, `make demo-clean`.
- 플래그: `-Wall -Wextra -O2 -pthread`. 링크: `-ljson-c -lrt` (haetae), `-lcurl -ljson-c` (헬퍼). JSON은 수업 실습(openai_chat.c)과 같은 json-c 사용 (cJSON 대신).
- 의존성: `sudo apt install build-essential libcurl4-openssl-dev libjson-c-dev` (README에 명시).

## 공통 규칙
| 규칙 | 내용 |
|---|---|
| `--trace` | 교안 함수 호출 직전 `[trace] stat("/usr/bin/passwd")` 형식으로 **stderr**에 출력. `TRACE(fmt, ...)` 매크로 하나로 통일 |
| 에러 | 시스템 콜 실패 시 `perror` 또는 `fprintf(stderr, "haetae: <동작>: %s\n", strerror(errno))`. 점검 도구 하나가 실패해도 CLI는 계속 |
| 출력 색 | High 빨강, Medium 노랑, Low 초록, 정보 회색. `isatty(1)`이 아니면 색 끔 |
| 위험도 | `HIGH`, `MEDIUM`, `LOW`, `INFO` 4단계 (도구·LLM·보고서 공통) |
| 결과 형식 | 도구 출력 1줄 = 1개 발견: `<위험도>\t<도구>\t<대상>\t<설명>` (탭 구분, LLM·보고서·HTTP 공통 입력) |
| 버퍼 | 도구 결과는 최대 4KB만 LLM에 전달. 넘으면 `...(N건 생략)` |
| 메모리 | 종료 시 valgrind 누수 0 목표 |

## 설계 원칙: UNIX 철학 (교안 Week01 p.5, Week02)
| 철학 | 해태에서 |
|---|---|
| **작은 도구들의 조합** | 점검 도구 16개는 각각 한 가지만 본다 (함수 1개 = 도구 1개, LangChain `@tool`처럼 표에 등록). LLM이 여러 도구를 동시에 부르고, `filter`·`count`로 결과를 다시 걸러 조합한다 (grep·sort·uniq 역할, 단 세션 결과만 입력 → 권한이 늘지 않음) |
| **텍스트 기반 인터페이스** | 모든 도구 출력은 `LEVEL\t도구\t대상\t설명` 텍스트 줄. 자식 → 부모(msg queue), 하네스 → LLM, 세션 파일, 웹 API 모두 같은 줄 |
| **모든 것은 파일이다** | 도구는 `/proc`, `/etc`, `/var/log` 파일만 읽어 시스템을 판단 (외부 명령 실행 없음). 세션(`*.jsonl`), 실제 전송 기록(`*.sent/NNNN.txt`), 보고서, 기준선도 전부 파일. 가짜 루트(`HAETAE_ROOT`)로 다른 서버의 파일 복사본도 분석 |
