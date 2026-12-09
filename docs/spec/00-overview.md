# 00. Overview and shared rules

## Constraints
- Builds and runs with `make` on Ubuntu 24.04. **The whole backend is C** (no Python). Only the frontend is React.
- Features **really call** Linux system calls (20+). The LLM is OpenAI (`gpt-6-luna` by default).
- The API key comes from the **`OPENAI_API_KEY` environment variable**, else from **`openai_key.key` next to the executable** (course convention; `key_load()` in src/util.c puts it into the environment so `llm_helper` inherits it). Never in source, git or a Docker image.

## Layout
```
haetae/
 ├─ AGENTS.md            # rules for coding agents
 ├─ Makefile
 ├─ README.md            # Korean: docs/readme/README.ko.md
 ├─ include/             # *.h
 ├─ src/
 │   ├─ main.c           # argument handling (--trace, --serve, --log <path>)
 │   ├─ repl.c           # 01
 │   ├─ llm.c            # 02 (main side: starts and talks to the helper)
 │   ├─ harness.c        # 03
 │   ├─ runner.c         # 04
 │   ├─ report.c         # 06
 │   ├─ http.c           # 07
 │   ├─ util.c           # shared
 │   ├─ tools/           # one file per audit tool
 │   ├─ trap/            # haetae-trap (honeypot shell)
 │   └─ daemon/          # haetaed
 ├─ helper/llm_helper.c  # 02 (separate binary, libcurl)
 ├─ frontend/            # 08 (React)
 ├─ demo/                # 09
 └─ docs/spec/
```

## Build
- `make` builds `haetae` and `llm_helper`. Also `make clean`, `make demo-env`, `make demo-clean`.
- Flags: `-Wall -Wextra -O2 -pthread`. Links `-ljson-c -lrt` (haetae), `-lcurl -ljson-c` (helper). JSON via json-c.
- Dependencies: `sudo apt install build-essential libcurl4-openssl-dev libjson-c-dev` (listed in the README).

## Shared rules
| Rule | Detail |
|---|---|
| `--trace` | Right before a system call, print `[trace] stat("/usr/bin/passwd")` to **stderr**. One `TRACE(fmt, ...)` macro for all |
| Errors | On a failed system call, `perror` or `fprintf(stderr, "haetae: <action>: %s\n", strerror(errno))`. One failing tool never stops the CLI |
| Colour | High red, Medium yellow, Low green, Info grey. Off when `isatty(1)` is false |
| Levels | `HIGH`, `MEDIUM`, `LOW`, `INFO` (shared by tools, LLM and reports) |
| Result format | One tool output line = one finding: `<level>\t<tool>\t<target>\t<desc>` (tab-separated; the common input for LLM, reports and HTTP) |
| Buffer | At most 4 KB of a tool's result goes to the LLM. Longer → `...(N omitted)` |
| Language | User-facing text is `T("English", "한국어")`: English by default, Korean with `HAETAE_LANG=ko` or a `ko_*` locale |
| Memory | Aim for zero valgrind leaks at exit |

## Design principle: the UNIX philosophy
| Principle | In haetae |
|---|---|
| **Small tools combined** | Each audit tool checks one thing (one function = one tool, registered in a table like a LangChain `@tool`). The LLM calls several at once and recombines results with `filter`/`count` (the grep/sort/uniq role, but only over session results → no extra privilege) |
| **Text interfaces** | Every tool prints `LEVEL\ttool\ttarget\tdesc` text lines. Child → parent (msg queue), harness → LLM, session files and the web API all carry the same lines |
| **Everything is a file** | Tools judge the system only from `/proc`, `/etc` and `/var/log` files (no external commands). Sessions (`*.jsonl`), the exact text sent (`*.sent/NNNN.txt`), reports and baselines are all files. A fake root (`HAETAE_ROOT`) lets it analyse a copy of another server's files |
