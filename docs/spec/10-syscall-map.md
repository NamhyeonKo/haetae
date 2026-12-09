# 10. System call map

> Where each system call is used. Run `./haetae --trace` to see every call as a `[trace]` line on stderr.
> Locations name the file and function (line numbers drift); grep for `TRACE(` to find the exact spot.

| # | Call | Purpose | Location |
|---|---|---|---|
| 1 | open / read / lseek | Read only the last 2 MB of authlog; read wtmp backwards one `struct utmp` at a time | src/tools/authlog.c, src/tools/logins.c |
| 2 | dup2 | Attach the LLM helper's stdin/stdout to pipes | src/llm.c (llm_start) |
| 3 | fcntl (F_SETLK / F_SETLKW) | Session file lock (refuse two writers), audit log lock, baseline lock | src/chat.c, src/report.c, src/tools/hash.c |
| 4 | fsync | Save reports and baselines | src/report.c |
| 5 | stat / lstat | Directory walk (lstat), path validation, permissions of files cron runs, authorized_keys mtime, API key file permissions | src/util.c (walk, key_load), src/harness.c (path_ok), src/tools/cron.c, src/tools/ssh.c |
| 6 | opendir / readdir | Walk directories and /proc; cron.d, sudoers.d, systemd, session list | src/util.c, src/tools/procs.c, src/chat.c (chat_list_json) |
| 7 | readlink | /proc/<pid>/exe (deleted binaries), socket:[inode] in /proc/*/fd, the latest link, /proc/self/exe (find llm_helper and openai_key.key) | src/tools/procs.c, src/tools/net.c, src/chat.c, src/llm.c, src/util.c (key_load) |
| 8 | symlink | `sessions/latest` link (made under a temp name, then rename) | src/chat.c |
| 9 | rename | Atomic save of reports and baselines, atomic swap of the latest link | src/report.c (renameat2, no overwrite), src/chat.c |
| 10 | unlink | Remove a leftover temp link | src/chat.c |
| 11 | chmod | Reports 0600 | src/report.c |
| 12 | mkdir | ~/.haetae, sessions, reports (0700) | src/util.c |
| 13 | fopen / fgets | /proc/net/tcp{,6}, /proc/<pid>/stat (CPU), /etc/shadow | src/tools/net.c, src/tools/cpu.c, src/tools/users.c |
| 14 | mkstemp | Temp files for reports and baselines | src/report.c |
| 15 | getpwent / getpwuid / getpwnam | Walk accounts (users, ssh, persist), owner names, nobody | src/util.c, src/runner.c (child_main) |
| 16 | utmp records (wtmp, btmp) | Remote root logins, failed logins | src/tools/logins.c |
| 17 | gethostname | host in reports and sessions | src/report.c |
| 18 | time / localtime / strftime | Session and report ids, displayed times | src/report.c |
| 19 | getenv | API key, model, HAETAE_ROOT, HAETAE_LANG | helper/llm_helper.c, src/http.c (api_status), src/util.c (sys_path, lang_init) |
| 20 | atexit | Remove the msg queue, restore the terminal, stop the helper | src/runner.c (runner_init), src/repl.c, src/main.c |
| 21 | setrlimit | Tool CPU 10 s, no file writes | src/runner.c (child_main) |
| 22 | fork | Run tools and the helper | src/runner.c (run_tools_parallel), src/llm.c (llm_start) |
| 23 | execl | Start the helper | src/llm.c (llm_start) |
| 24 | waitpid | Reap children, check the helper is alive (WNOHANG) | src/runner.c (run_tools_parallel), src/llm.c |
| 25 | _exit | Tool child exit | src/runner.c (child_main) |
| 26 | setgroups / setgid / setuid | When run as root, drop audit children to nobody (and drop root's supplementary groups) | src/runner.c (child_main) |
| 27 | sigaction | SIGINT cancel, SIGALRM timeout, ignore SIGPIPE | src/main.c |
| 28 | kill / alarm | Cancel and timeout (tools 15 s, LLM 40 s, think mode 75 s) | src/runner.c (run_tools_parallel), src/llm.c |
| 29 | tcgetattr / tcsetattr | Raw input, ↑↓ history, multibyte backspace | src/repl.c |
| 30 | pthread_create / join / detach | Daemon event collection, HTTP connections, async AI analysis | src/daemon/haetaed.c (main), src/http.c (api_ask, http_serve) |
| 31 | pthread_mutex_lock / pthread_sigmask | Serialise runs (run_mu), running session (state_mu), choose which thread gets signals | src/http.c |
| 32 | poll | Watch stdin + the LLM pipe, AI wait indicator every 0.1 s | src/llm.c |
| 33 | mmap / munmap | File hashing, daemon stats shared memory | src/tools/hash.c, src/tools/trap.c (trap_stats_read) |
| 34 | pipe | LLM helper channel | src/llm.c (llm_start) |
| 35 | msgget / msgsnd / msgrcv / msgctl | Collect tool results and done messages; as root, hand the queue to nobody (IPC_SET) | src/runner.c (runner_init, child_send, run_tools_parallel) |
| 36 | shm_open / ftruncate | Share honeypot stats | src/daemon/haetaed.c, src/tools/trap.c (trap_stats_read) |
| 37 | sem_open / sem_wait / sem_post | Synchronise honeypot stats reads and writes | src/daemon/haetaed.c (stats_lock, stats_unlock), src/tools/trap.c (trap_stats_read) |

## Honeypot

| # | Call | Purpose | Location |
|---|---|---|---|
| 38 | getenv | Tell attacker and mode from SSH_CONNECTION, SSH_ORIGINAL_COMMAND, SSH_USER_AUTH | src/trap/trap.c |
| 39 | setrlimit | trap limits: CPU 300 s, files 1 MB, 32 processes | src/trap/trap.c |
| 40 | sigaction / alarm | ^C, disconnect (SIGHUP), 10-minute idle exit, LLM 8 s timeout | src/trap/trap.c |
| 41 | atexit | Guarantee the session_end event | src/trap/trap.c |
| 42 | opendir / readdir / lstat | Copy decoy templates, fake ls and find (links not followed) | src/trap/sandbox.c, src/trap/builtins.c |
| 43 | open(O_NOFOLLOW) / read / write / unlink / rename / mkdir | cat, echo >, rm, mv, mkdir inside the decoy folder | src/trap/sandbox.c |
| 44 | readlink / symlink | Join exec-mode connections from the same IP into one session | src/trap/trap.c |
| 45 | tcgetattr / tcsetattr | Turn off echo and capture the sudo password | src/trap/trap.c |
| 46 | fcntl (F_SETLKW) | Record locks on session state, spool and jsonl | src/trap/trap.c, src/daemon/haetaed.c |
| 47 | ftok / msgget / msgsnd(IPC_NOWAIT) / msgrcv | trap → daemon events | src/trap/trap.c, src/daemon/haetaed.c |
| 48 | umask / fork / setsid / chdir / close / dup | Daemonise haetaed | src/daemon/haetaed.c |
| 49 | fcntl (F_SETLK) | Single daemon instance (pid file lock) | src/daemon/haetaed.c |
| 50 | openlog / syslog | Alerts for new sessions, bait access, bait username login attempts | src/daemon/haetaed.c |
| 51 | pthread_create / join | msgrcv collector thread | src/daemon/haetaed.c |
| 52 | shm_open / ftruncate / mmap / sem_open / sem_wait / sem_post | Live stats (daemon writes, CLI reads) | src/daemon/haetaed.c, src/tools/trap.c |
| 53 | lseek / read | Tail auth.log to spot bait username login attempts | src/daemon/haetaed.c |
| 54 | clock_gettime / clock_nanosleep (CLOCK_MONOTONIC, TIMER_ABSTIME) | Tarpit: delay each answer once a session is judged an AI agent; an absolute deadline keeps EINTR restarts from stretching it | src/trap/trap.c (tarpit) |
