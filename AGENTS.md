# AGENTS.md — haetae 작업 지침

- 대상: Ubuntu 24.04, `make`로 빌드. 백엔드는 **C만** (파이썬 금지). 프론트(`frontend/`)만 React.
- 기능은 교안 시스템 콜을 실제로 호출해서 구현한다. 새 호출은 `TRACE(...)`로 감싸 `--trace`에 보이게 하고 `docs/spec/10-syscall-map.md`를 갱신한다.
- 도구 결과 형식은 1줄 1발견 `LEVEL\ttool\ttarget\tdesc` (LEVEL = HIGH|MEDIUM|LOW|INFO).
- LLM은 `llm_helper`(OpenAI Responses API, 기본 `gpt-6-luna`)를 통해서만. API 키는 `OPENAI_API_KEY` 환경변수로만, 소스·tar에 넣지 않는다.
- LLM이 실행할 수 있는 것은 `harness.c`의 허용 목록 도구뿐. 임의 명령 실행 경로를 추가하지 않는다.
- 점검 도구는 읽기 전용. 시스템 파일은 `sys_path()`로 읽어 `HAETAE_ROOT=demo/root`(가짜 루트)에서 테스트 가능하게 한다. 새 도구는 `demo/setup.sh`에 문제를 심고 `demo/test.sh`에 기대 위험도를 추가.
- TRACE 인자에 부작용 있는 호출을 넣지 않는다 (--trace 없으면 평가되지 않음).
- 변경 후 확인: `make` 경고 0, `make demo-env && make test`.
