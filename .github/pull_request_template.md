## What

<!-- What changes and why, in a few lines. Link the issue if there is one. -->

## How it was checked

- [ ] `make` with zero warnings
- [ ] `make demo-env && make test`
- [ ] `make scenarios` (real API, ~$0.01) — only if the harness, prompts or tool output changed
- [ ] `sh demo/run.sh` — only if the lab, demo or dashboard changed

## Rules (AGENTS.md)

- [ ] New system calls are wrapped in `TRACE(...)` and listed in `docs/spec/10-syscall-map.md`
- [ ] New user-facing text uses `T("English", "한국어")` with the same arguments in both
- [ ] New tools are read-only, use `sys_path()`, plant a problem in `demo/setup.sh` and add a check to `demo/test.sh`
- [ ] No new way for the LLM to run arbitrary commands; no API key in source, images or logs
