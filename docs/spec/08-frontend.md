# 08. Frontend (React, minimal)

## Purpose
A screen for demos. Kept small on purpose.

## Stack
Vite + React in `frontend/`. In development `npm run dev` (5173) → proxies `/api` to the backend on 8787. `node_modules` is never committed.

## Screen (chat style, one page)
1. **Left**: `+ New conversation`, session list (risk badge, first question, question and tool counts)
2. **Top**: host, AI key status, demo-mode badge, session id and cost, **"Show tool calls" toggle**
3. **Conversation**: user bubble / **tool call card (toggle)**: `▸ cron · HIGH 2 · 5 rows · 1ms`, click for the result table / red BLOCKED line / **💭 reasoning summary (toggle)** / answer card (risk badge, SUMMARY, FINDINGS, copy proposed commands) / compaction divider (expand the summary)
4. **While analysing**: spinner + elapsed time; tool cards appear as they finish (session file polling)
5. **Input**: Enter sends, `💭 Think mode` toggle, `🛠 Tools` panel (takes a path or honeypot session ID per tool and records into the same session)
6. **Failures**: analysis failures show in the chat; the honeypot list, stats and replay tell an empty result apart from a failed lookup.
7. **Language**: English by default; Korean when the server runs with `HAETAE_LANG=ko` (`/api/status` → `lang`). Strings go through `L(en, ko)` in `main.jsx`.

## Done criteria
- [x] 15 headless Chrome checks pass (tool run, question → live tool cards → answer, think mode, toggles, session switch, 390 px mobile)
