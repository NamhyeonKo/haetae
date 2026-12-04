# 04. Tool runner

## Purpose
Run audit tools **isolated in child processes** and collect their results in the main process. Direct commands (01), the AI (03) and HTTP (07) all use it.

## Interface
```c
int run_tool(const char *name, int argc, char **argv, struct finding_list *out);
int run_tools_parallel(struct tool_req *reqs, int n, struct finding_list *out); // several AI requests / "/scan"
```

## Behaviour
1. Once at start: create a message queue with `msgget(IPC_PRIVATE, 0600)`; `msgctl(IPC_RMID)` in `atexit`.
2. `fork` per tool:
   - Child: `setrlimit(RLIMIT_CPU, 10 s)`, `setrlimit(RLIMIT_FSIZE, 0)` (no file writes). If running as root and the tool does not need root (users, view): `setgroups(0, NULL)`, `setgid`/`setuid(nobody)`. The queue owner must first be set to nobody with `msgctl(IPC_SET)` so the child can `msgsnd` (`getpwnam("nobody")`).
   - The child sends one finding per `msgsnd` (mtype = child pid, body = one result line, at most 512 B). At the end it sends `__DONE__` and `_exit`s with its status.
3. Parent: collect with `msgrcv` → done when the number of `__DONE__` equals the number of children. Reap with `waitpid`.
4. Timeout: parent `alarm(15)` → on SIGALRM, `kill(SIGKILL)` the remaining children and add `INFO\t<tool>\t-\ttimeout`.
5. For parallel runs in a terminal, the parent counts `__DONE__` messages and shows `[3/7] checking...` on stderr. The honeypot daemon's live stats travel through shared memory and a semaphore.

## System calls
`fork`, `waitpid`, `_exit`, `setrlimit`, `setgroups`, `setgid`, `setuid`, `getpwnam`, `msgget/msgsnd/msgrcv/msgctl`, `alarm`, `kill`, `sigaction`

## Done criteria
- [ ] One tool's result equals running it directly
- [ ] Parallel run with progress display
- [ ] A deliberately looping tool → timeout after 15 s, CLI fine
- [ ] After exit, nothing left in `ipcs -q` or `/dev/shm`
