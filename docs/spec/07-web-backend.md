# 07. Web backend (`--serve`)

## Purpose
Serve data and audit runs to the React dashboard. **The backend is C.**

## Running
`./haetae --serve [port]` (default 8787, **binds to 127.0.0.1 only**). Runs in the foreground; Ctrl+C stops it.
- `HAETAE_BIND=0.0.0.0`: only for viewing from a browser outside a Docker container. There is no authentication, so it prints a warning at start; on the host, publish it to localhost only with `-p 127.0.0.1:8787:8787`.
- Static files: the built dashboard from `HAETAE_WEB` or `frontend/dist` (paths containing `..` are rejected).

## API
| Method | Path | Action |
|---|---|---|
| GET | `/api/status` | `{host, version, ai, demo_root, running, lang}` (`lang` is `en` or `ko`; the dashboard follows it) |
| GET | `/api/tools` | Tool list `[{name, help, arg, noargs, local}]`. `arg` is `path`, `session` or `null` |
| GET | `/api/sessions` | Session list `[{id, started, updated, title, risk, questions, tools, usd}]` |
| GET | `/api/sessions/<id>` | `{id, running, entries:[every line of the session file]}`. id must be `[0-9-]` only (blocks path tricks) |
| POST | `/api/ask` | `{question, session?, think?}` → returns `{session}` **immediately**; analysis runs on a worker thread. 409 if an analysis is already running. FIX is only proposed, never run |
| POST | `/api/run` | `{tool, args, session?}` → runs and records `by:user` in the session (new session if none). Same validation as the allow-list (03) |
| GET | `/api/reports[/<id>]` | Report list / raw report |

- **Live progress = re-reading the session file**: during analysis the UI calls `GET /api/sessions/<id>` every 0.7 s. The harness appends a line per tool call, so progress shows without streaming (SSE).
- If format errors keep the analysis from concluding, the session records a failure event and the evidence collected. If a basic-audit fallback produced results, an audit report is saved.
- A failure to read honeypot files returns HTTP 500. With no records, the list is an empty array and a single session lookup returns 404.
- Response header `Content-Type: application/json`. No CORS header (same-origin only).
- **Trust boundary**: the `Host` header must be an IP literal, `localhost` or `[…]`, otherwise 403 (blocks DNS rebinding). POST requires `Content-Type: application/json`, otherwise 415 (blocks simple-form CSRF).
- Request body at most 8 KB, otherwise 413.

## Structure
- Main thread: `socket` → `bind` → `listen` → `accept` loop.
- `pthread_create` + `pthread_detach` per connection. There is one tool runner and one LLM helper, so runs are serialised with `run_mu`; the running session id is guarded by `state_mu`. `/api/ask` runs on a separate detached worker thread.
- Signals: `pthread_sigmask` so only the main thread gets SIGINT and only the running thread gets SIGALRM.

## Done criteria
- [x] `curl localhost:8787/api/status` answers
- [x] `/api/reports/../../etc/passwd` → 400
- [x] A foreign `Host` → 403, a `text/plain` POST → 415 (checked in `make test`)
- [x] Two `/api/ask` at once → the second gets 409, the server survives
- [x] Session lookup during analysis → running=true, tool lines grow live
