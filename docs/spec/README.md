# Haetae (해태) specs

> Each spec follows **purpose → interface → behaviour → system calls → error handling → done criteria**.
> Specs are numbered in build order. The done criteria double as tests.

| # | File | Feature |
|---|---|---|
| 00 | [00-overview.md](00-overview.md) | Constraints, layout, build, shared rules (`--trace`, output format, errors) |
| 01 | [01-repl.md](01-repl.md) | Interactive CLI, command dispatch, Ctrl+C |
| 02 | [02-llm-helper.md](02-llm-helper.md) | LLM helper process, pipe protocol, masking, fallback, cost |
| 03 | [03-harness.md](03-harness.md) | Agent loop (CALL/ANSWER), allow-list, prompts |
| 04 | [04-tool-runner.md](04-tool-runner.md) | Tool child processes, isolation, msg queue, timeouts, progress |
| 05 | [tools/](tools/) | Audit tools |
| 06 | [06-report-log.md](06-report-log.md) | Report JSON, session log, record locks |
| 07 | [07-web-backend.md](07-web-backend.md) | `--serve` C HTTP API |
| 08 | [08-frontend.md](08-frontend.md) | React dashboard (minimal) |
| 09 | [09-demo-env.md](09-demo-env.md) | `make demo-env`, demo scenarios = acceptance tests |
| 10 | [10-syscall-map.md](10-syscall-map.md) | System call map (kept up to date) |

## Honeypot extension
[honeypot/README.md](honeypot/README.md): haetae-trap, haetaed, CLI extension, dashboard, demo (specs 11–15).
