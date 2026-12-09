# 02. LLM helper

## Purpose
Keep OpenAI traffic in a **separate child process**. The main process talks to it only over pipes.

## Parts
- `llm_helper` (separate C binary, libcurl + json-c) uses the **OpenAI Responses API** (`/v1/responses`). The main process starts it once with `fork` + `execl` and reaps it at exit.
- Main ↔ helper: **two pipes**, attached to the child's stdin/stdout with `dup2`.

## Pipe protocol (line-based text)
Main → helper (one request):
```
@@ROLE system
<content, several lines>
@@ROLE user
<content, several lines>
@@ROLE assistant
...
<<<SEND>>>
```
Helper → main (one reply):
```
@@USAGE <input tokens> <output tokens>
<reply, several lines>
<<<END>>>
```
On error: `@@ERROR <message>` then `<<<END>>>`.
- The helper is **stateless**. The main side (03) keeps the conversation and sends all of it every time.

## Helper behaviour
1. Read the key with `getenv("OPENAI_API_KEY")` (haetae fills it from `openai_key.key` next to the executable when unset). If unset or empty, every request gets `@@ERROR no api key (set OPENAI_API_KEY or put openai_key.key next to haetae)`.
2. Build the request JSON (`model`, `input`=messages, `max_output_tokens`=2000, `reasoning.effort`=low, `store`=false) and POST over HTTPS. The model is `HAETAE_MODEL`, default `gpt-6-luna`.
3. Pull the text and usage tokens out of the reply JSON → write them to stdout in the format above and `fflush`.
4. curl timeout 30 s. `OPENAI_RESPONSES_URL` overrides the URL (for a mock server in tests).

## Main side (`llm.c`)
- `llm_request(msgs[], n, out, outsz, &usage)`: write the request → read up to `<<<END>>>`. `alarm(40)` as a second timeout.
- **Masking** (right before sending): secrets such as passwords and tokens in tool output are replaced with `[REDACTED]`; the exact text sent is saved under `~/.haetae/sessions/<id>.sent/`.
- **Cost**: session input/output tokens × price ($0.10 / $0.50 per 1M) → `/cost`, and printed at exit.
- **Fallback**: on `@@ERROR`, timeout or a dead helper (checked with `waitpid` WNOHANG), print that the AI is unavailable and show the tool results as they are. Try restarting the helper once.

## System calls
`pipe`, `fork`, `execl`, `dup2`, `close`, `read`, `write`, `waitpid`, `alarm`, `kill`, `getenv`

## Done criteria
- [ ] A "hello" request → reply and token counts come back
- [ ] Run without a key → fallback message, the CLI keeps working
- [ ] With the network blocked → fallback within 40 s
- [ ] `/cost` matches the sum of usage
