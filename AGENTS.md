# AGENTS.md — working rules for haetae

- Target: Ubuntu 24.04, built with `make`. The backend is **C only** (no Python). Only `frontend/` is React.
- Features call the Linux system calls directly. Wrap every new call in `TRACE(...)` so `--trace` shows it, and update `docs/spec/10-syscall-map.md`.
- Tool output is one finding per line: `LEVEL\ttool\ttarget\tdesc` (LEVEL = HIGH|MEDIUM|LOW|INFO).
- The LLM is reached only through `llm_helper` (OpenAI Responses API, default `gpt-6-luna`). The API key comes from the `OPENAI_API_KEY` environment variable, else from `openai_key.key` next to the executable (the course convention, loaded by `key_load()`); never put it in source, git or a Docker image.
- The LLM can run only the allow-listed tools in `harness.c`. Never add a path that runs arbitrary commands.
- Audit tools are read-only. Read system files through `sys_path()` so they can be tested against `HAETAE_ROOT=demo/root` (a fake root). A new tool plants its problem in `demo/setup.sh` and adds its expected level to `demo/test.sh`.
- Never put calls with side effects inside `TRACE` arguments (they are not evaluated without `--trace`).
- User-facing text is bilingual: `T("English", "한국어")` (English by default, Korean with `HAETAE_LANG=ko` or a `ko_*` locale). Both arms take the same arguments in the same order. Attacker-facing honeypot output stays English.
- Check after a change: zero `make` warnings, `make demo-env && make test`.
