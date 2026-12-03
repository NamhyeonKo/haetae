# Haetae (해태) 스펙 목록

> 각 스펙은 **목적 → 인터페이스 → 동작 → 시스템 콜 → 에러 처리 → 완료 기준** 순서.
> 구현 순서는 번호 순. 완료 기준을 테스트로 삼는다.

| # | 파일 | 기능 | 일정 |
|---|---|---|---|
| 00 | [00-overview.md](00-overview.md) | 제약, 폴더 구조, 빌드, 공통 규칙 (`--trace`, 출력 형식, 에러) | 12/1 |
| 01 | [01-repl.md](01-repl.md) | 대화형 CLI, 명령 디스패치, Ctrl+C | 12/1–2 |
| 02 | [02-llm-helper.md](02-llm-helper.md) | LLM 헬퍼 프로세스, pipe 프로토콜, 마스킹, 폴백, 비용 | 12/1–2 |
| 03 | [03-harness.md](03-harness.md) | 에이전트 루프 (CALL/ANSWER), 허용 목록, 프롬프트 | 12/7–8 |
| 04 | [04-tool-runner.md](04-tool-runner.md) | 도구 자식 실행, 격리, msg queue, 타임아웃, 진행률 | 12/9–10 |
| 05 | [tools/](tools/) | 점검 도구 7개 (`perm`, `suid`, `users`, `authlog`, `procs`, `ports`, `hash`) | 12/3–6 |
| 06 | [06-report-log.md](06-report-log.md) | 보고서 JSON, 세션 로그, 레코드 락 | 12/9 |
| 07 | [07-web-backend.md](07-web-backend.md) | `--serve` C HTTP API | 12/11 |
| 08 | [08-frontend.md](08-frontend.md) | React 대시보드 (최소) | 12/11 |
| 09 | [09-demo-env.md](09-demo-env.md) | `make demo-env`, 시연 시나리오 = 인수 테스트 | 12/12 |
| 10 | [10-syscall-map.md](10-syscall-map.md) | 교안 함수 매핑표 (개발 중 갱신) | 계속 |

## 허니팟 확장 (12/03)
[honeypot/README.md](honeypot/README.md): haetae-trap, haetaed, CLI 확장, 대시보드, 시연 스펙 (11~15).
