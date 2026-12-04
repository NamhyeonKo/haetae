# 05. Audit tools — shared rules

- Shape: `int tool_<name>(int argc, char **argv, emit_fn emit);` — call `emit(level, tool, target, desc)` once per finding. The runner (04) wires emit to `msgsnd`.
- Audit tools are read-only. A user's `hash init` writes a baseline file. The harness shows FIX as a proposal to review.
- Return 0 on success, -1 on failure (`errno` kept). With no findings the runner adds `INFO\t<tool>\t-\tno issues`.
- Symbolic links are not followed (`lstat`). Directory walks go at most 8 deep and 100,000 files.
- Each tool is registered once in `runner.c`'s `struct tool_def` table (name, function, root need, argument kind, English and Korean help).
- **Fake root for demos**: `HAETAE_ROOT=demo/root` prefixes the paths file checks read.
  - `/etc/...`, `/var/log/...` and home directories a tool reads → `demo/root/...` (`sys_path()`)
  - Path arguments (`perm /opt`, `view /opt/backup.sh`, `hash check /opt`) are run as `demo/root/opt…` too (`arg_path()`)
  - The `demo/root` prefix is stripped from paths in results (`strip_root()`, once in the child's emit) → the AI sees a single path scheme
  - `procs`, `cpu`, `ports` and `conns` read the real `/proc` of the running environment and, in demo mode, say so in an INFO line.
  - Mixed path schemes once made the AI audit the real /opt with `perm /opt`; that is why everything goes through one scheme.
- Incident investigation order: **intrusion → execution → persistence → communication → change** (also a hint in the system prompt).

| Stage | Tool | Looks at | System calls | Spec |
|---|---|---|---|---|
| Intrusion | `authlog [hours]` | SSH brute force, success after failures | open, fstat, lseek, read | [authlog.md](authlog.md) |
| Intrusion | `logins [hours]` | wtmp and btmp (`struct utmp`), remote root logins | open, lseek, read | [logins.md](logins.md) |
| Intrusion, persistence | `ssh` | sshd config, authorized_keys | opendir, stat, getpwent | [ssh.md](ssh.md) |
| Persistence | `users` | UID 0, system accounts that can log in, empty passwords (shadow) | getpwent, fopen/fgets | [users.md](users.md) |
| Execution | `procs` | Deleted binaries, execution from /tmp | opendir, readlink, stat | [procs.md](procs.md) |
| Execution | `cpu` | Heavy CPU use (coin miners) | opendir, fopen/fgets (/proc/pid/stat) ×2 | [cpu.md](cpu.md) |
| Persistence | `cron` | Scheduled jobs, permissions of what they run, suspicious commands | opendir, stat, open/read | [cron.md](cron.md) |
| Persistence | `persist` | ld.so.preload, rc.local, systemd services, shell init | opendir, lstat, open/read | [persist.md](persist.md) |
| Privilege escalation | `sudoers` | NOPASSWD, shell-escape commands, writable sudoers | opendir, stat, open/read | [sudoers.md](sudoers.md) |
| Privilege escalation | `suid <dir>` | SUID/SGID files | opendir, lstat, getpwuid, strftime | [suid.md](suid.md) |
| Privilege escalation | `perm <dir>` | World-writable files | opendir, lstat | [perm.md](perm.md) |
| Communication | `ports` | LISTEN ports | fopen/fgets (/proc/net/tcp), readlink | [ports.md](ports.md) |
| Communication | `conns` | ESTABLISHED connections, reverse shells | fopen/fgets, readlink (/proc/*/fd) | [conns.md](conns.md) |
| Change | `recent [hours] [dir]` | Recently changed files, mtime/ctime mismatch | opendir, lstat, time | [recent.md](recent.md) |
| Change | `hash <check\|init> <dir>` | Changes against a baseline | open, mmap, fcntl, mkstemp, rename | [hash.md](hash.md) |
| Inspect | `view <file>` | First 3 KB of a file (AI: reported files only, no secret files) | open(O_NOFOLLOW), fstat, read | 03-harness |
| Combine | `filter <tool\|all> [levels] [keywords] [top N]` | Filter earlier results in this session (no system access) | (session file only) | 03-harness |
| Combine | `count <tool\|all> [level\|target\|tool]` | Count earlier results by a key | (session file only) | 03-harness |

Shared suspicious-command patterns (`suspicious_cmd`, util.c): `/dev/tcp/`, `bash -i`, `nc -e`, `curl|sh`, `wget|sh`, `base64 -d`, Python sockets, `LD_PRELOAD=`, `chmod +s`, `/dev/shm/` — used by both cron and persist.
