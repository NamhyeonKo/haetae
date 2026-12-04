# 12. haetaed (collector daemon)

## Purpose
Receive trap events, store and aggregate them, and raise alerts. A classic UNIX daemon.

## Running
`sudo ./haetaed [--foreground]` / stop with `kill -TERM $(cat <base>/haetaed.pid)`

## Behaviour
1. Daemonise: `umask(0)`, `fork` → `setsid` → ignore SIGHUP → `fork`, `chdir("/")`, close fds, attach `/dev/null`, `openlog("haetaed", LOG_PID, LOG_DAEMON)`.
2. Single instance: `fcntl(F_SETLK)` lock on the pid file.
3. Create the msg queue `msgget(ftok(...), IPC_CREAT|0622)` (so the trap account can send).
4. Receiver thread: `msgrcv` loop → `fcntl(F_SETLKW)` then append to the session's jsonl → update stats.
5. Stats: `shm_open("/haetae_stats")` + `ftruncate` + `mmap`, updated under `sem_wait/sem_post`.
6. Spool absorption: at start and every minute, `opendir(spool)` → move files written while no daemon ran (`rename`).
7. Alerts (`syslog(LOG_WARNING)`):
   - new session, `sudo_pw` captured, `download`
   - **Bait username login attempt**: a username in `auth.log` matching a bait account raises a HIGH alert. It is linked to a session from the same IP first, otherwise to the latest session that recorded that username. Judging credential reuse needs further evidence.
8. Signals: SIGTERM → clean up (no `msgctl IPC_RMID`, so trap can keep sending) and exit.

## HTTP API (served by `haetae --serve`)
| Path | Content |
|---|---|
| `GET /api/trap/stats` | Shared-memory stats, bait username login attempts `bait_account_attempts` (legacy field `canary` also provided) |
| `GET /api/trap/sessions` | Session list with per-session `bait_account_attempts` (legacy field `canary_used` also provided) |
| `GET /api/trap/sessions/<id>` | Event array (for replay) |

New logs record `bait_account_attempt` events. Legacy `canary_used` events in old JSONL are read with the same meaning in stats and replay.

## System calls
`umask`, `fork`, `setsid`, `chdir`, `close`, `open`, `dup2`, `openlog/syslog`, `fcntl`, `msgget/msgrcv`, `shm_open/ftruncate/mmap`, `sem_open/sem_wait/sem_post`, `pthread_create`, `sigaction`, `opendir`, `rename`, `lseek/read`

## Done criteria
- [ ] In `ps -ef`: parent 1, no terminal
- [ ] A second instance is refused
- [ ] Two concurrent trap logins → events stored per session without mixing
- [ ] Spool absorbed after a daemon restart
- [ ] Alerts in `journalctl -t haetaed` (or /var/log/syslog)
