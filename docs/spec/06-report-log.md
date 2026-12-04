# 06. Session files, reports, audit log

## Session file (conversation record) — the Claude Code / Codex / pi approach
All three agents use **one append-only JSONL file per session**
(Claude Code `~/.claude/projects/<cwd>/<uuid>.jsonl`, Codex `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`,
pi `~/.pi/agent/sessions/--<cwd>--/<ts>_<id>.jsonl`). Haetae uses pi's layout, simplified to have no branching.

```
~/.haetae/sessions/<YYYYmmdd-HHMMSS-pid>.jsonl    0600, one line = one event
~/.haetae/sessions/latest -> <last session>.jsonl symlink (made under a temp name, then rename → atomic swap)
~/.haetae/sessions/<id>.sent/<seq>.txt           exactly what was sent to the LLM (after masking, 0600) — for audits
```
| type | fields | meaning |
|---|---|---|
| `session` | id, host, user, cwd, model, haetae, root | header on line 0 |
| `user` | text, think | user question |
| `assistant` | text, think (reasoning summary), in, out, ms, risk | LLM reply (CALL or ANSWER) |
| `tool` | by (ai, user, fallback), call, blocked, reason, ms, findings[] | one tool call and its full result |
| `note` | text | harness notes to the LLM (step limit, format error) |
| `fix` | cmd, result | FIX approve/reject from older-version sessions |
| `compaction` | summary, first_kept, chars_before, chars_after | conversation compaction |
| `error`, `report` | text / id | AI failure, report id |

- Every line has `seq` (line number) and `ts`. Each line is written with one `write`, so a crash cuts only at line boundaries. Broken lines are skipped when reading; if the last line is cut, a newline is written before appending.
- **Session lock**: `fcntl(F_SETLK, F_WRLCK)` while writing. Another process trying to continue the same session is refused.
- **The LLM context is rebuilt from the file every step**: system + [compaction summary] + lines after `first_kept`. Tool results are cut to 4 KB per call (by level) when sent; the file keeps everything.
- **Compaction**: when the context passes 60,000 characters (≈20k tokens), keep the last 16,000 and summarise the rest with the LLM → **append** a `compaction` line. Original lines are never deleted (as in all three agents). `/compact` summarises everything.
- No file compression (zstd etc.): a session is tens of KB. (Only Codex archives old sessions as `.jsonl.zst`.)
- Commands: `haetae -c` / `--resume [id]`, `/sessions`, `/resume`, `/new`, `/history`, `/compact`. Web: `GET /api/sessions[/<id>]`.

## Audit log
- Path: `~/.haetae/session.log` (`mkdir` 0700, created if missing).
- Records commands, CALL, BLOCKED and errors. FIX proposals are in the analysis reply and the report. One log line: `<ISO time>\t<kind>\t<content>`.
- Several haetae processes (CLI + `--serve`) write at once, so every write is `fcntl(F_SETLKW, F_WRLCK)` → `write` → unlock, on a file opened with `O_APPEND`.

## Report (`/report`, and automatically per AI question) — JSON summary of one question, linked by the `session` field
- Path: `~/.haetae/reports/<YYYYmmdd-HHMMSS>.json`, mode 0600 (`chmod`).
- Saving: `mkstemp` in the same folder → `write` → `fsync` → `rename` (a crash never leaves a half-written file visible).
- Schema:
```json
{
  "id": "20261201-103000",
  "host": "gethostname value",
  "user": "user running haetae",
  "created": "2026-12-01T10:30:00+09:00",
  "question": "Any signs this server was broken into?",   // null for a direct run
  "steps": [ {"call": "authlog 24", "blocked": false} ],
  "findings": [ {"level": "HIGH", "tool": "authlog", "target": "203.0.113.7", "desc": "..."} ],
  "ai": { "risk": "HIGH", "summary": "...", "answer": "...full text...", "fixes": ["chmod o-w /srv/a.sh"] },
  "cost": { "in_tokens": 15000, "out_tokens": 2000, "usd": 0.0025 }
}
```
- JSON is built with json-c (avoids string-escaping mistakes).

## System calls
`mkdir`, `open(O_APPEND)`, `fcntl(F_SETLKW)`, `write`, `mkstemp`, `fsync`, `rename`, `chmod`, `gethostname`, `getpwuid(getuid())`, `time`, `localtime`, `strftime`

## Done criteria
- [ ] After `/report`, the JSON is valid (e.g. `jq .`)
- [ ] With the CLI and `--serve` running together, log lines never interleave
- [ ] File mode 0600
