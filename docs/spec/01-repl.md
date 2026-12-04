# 01. REPL (interactive CLI)

## Purpose
Take commands or natural language at a prompt, like the Codex CLI.

## Interface
```
$ ./haetae [--trace] [--think] [--log <authlog path>] [-c | --resume [id]]
haetae v0.1 — server security analysis CLI. /help lists commands
haetae> /suid /usr/bin                          # run a built-in tool directly
haetae> any signs this server was broken into?  # no leading '/' → AI mode (03)
```

| Command | Action |
|---|---|
| `/help` | List commands |
| `/<tool> [args]` (see tools/README), `/scan` | Run a tool (through 04), record it in the session |
| `/report` | Save the current session's results (06) |
| `/cost` | Session tokens and cost (02) |
| `/sessions` `/resume <id>` `/new` `/history` `/compact` | Sessions (06) |
| `/think [on\|off]` | Think mode (03) |
| `/exit`, Ctrl+D | Quit (prints a cost summary) |

## Behaviour
1. At start, save the terminal settings with `tcgetattr` and register a restore with `atexit`.
2. Input is handled in raw mode (`tcsetattr`, `ICANON` and `ECHO` off): backspace, ↑↓ history (last 50), Enter.
   - If `isatty(STDIN_FILENO)` is false (piped input), skip raw mode and read lines with `fgets`.
3. Trim the line → ignore empty lines → a leading `/` looks up the command table, otherwise `harness_ask()`.
4. While the AI works, `poll()` watches both stdin and the LLM pipe (to catch Ctrl+C).

## Single run

`./haetae [--trace] [--log <auth.log>] --tool <tool> [args...]` runs one tool. stdout carries only `LEVEL<TAB>tool<TAB>target<TAB>desc`; usage errors and traces go to stderr. Exit codes: 0 success, 1 run failure, 2 usage error, 130 cancelled.

## Ctrl+C
- The `sigaction(SIGINT)` handler only sets `volatile sig_atomic_t cancel_flag = 1`.
- At the prompt: clear the line and show a new prompt.
- During analysis: `kill(pid, SIGTERM)` the running tool children and LLM request → print `^C analysis cancelled` and return to the prompt. **The CLI does not exit**.

## System calls
`tcgetattr/tcsetattr`, `sigaction`, `poll`, `read`, `write`, `atexit`, `isatty`

## Done criteria
- [ ] `/help`, `/exit`, Ctrl+D work
- [ ] Unknown command → `haetae: unknown command: /foo (try /help)`
- [ ] ↑ recalls the previous command
- [ ] Piped input such as `echo "/users" | ./haetae` works
- [ ] Ctrl+C during analysis → back to the prompt, terminal intact
