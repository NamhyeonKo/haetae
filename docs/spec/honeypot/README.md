# Haetae honeypot extension

> "In the age of AI-driven hacking, deceive and catch with AI." Attackers (people or AI agents) who log into a decoy account are held in a fake environment, and their behaviour is collected, analysed and answered.
> The demo flows from honeypot session replay → C audit evidence → LLM summary and proposed response.

## Four parts

| Binary | Role | Spec |
|---|---|---|
| `haetae-trap` | The decoy account's **login shell**. Fake shell, bait files, event sender | [11-trap.md](11-trap.md) |
| `haetaed` | **Collector daemon**. Stores events, live stats, alerts | [12-daemon.md](12-daemon.md) |
| `haetae` | The **analysis CLI**. Adds attack-session analysis tools and FIX proposals | [13-cli.md](13-cli.md) |
| `frontend/` | React dashboard. Live session replay | [14-dashboard.md](14-dashboard.md) |

## Overall flow
```
 attacker (person or AI agent)
   │  ssh backup@server   ← the real sshd handles the protocol (no socket code needed)
   ▼
 ① haetae-trap (login shell of the backup account, runs unprivileged)
    ├ fake shell: shows the decoy directory with opendir/stat; commands are never really executed
    ├ unknown command → command not found
    ├ guesses intent with C rules → creates bait files (canary credentials)
    └ one command = one event ──XSI msg queue──▶
 ② haetaed (daemon, root or a dedicated account)
    ├ msgrcv → <base>/log/<session>.jsonl (record locks)
    ├ stats → POSIX shared memory + semaphore
    ├ spots bait username login attempts → syslog alert
 ③ haetae CLI: "analyse the attacker who just came in"
    ├ new tools trap_sessions / trap_replay / trap_stats / trap_iocs (read-only)
    └ ANSWER: attack stages, AI signals, IOCs, proposed response to review
 ④ React: session list, command timeline replay, AI verdict badge
```

## IPC contract (shared by all three programs, `include/trap.h`)
| Channel | Direction | Content |
|---|---|---|
| XSI msg queue, `ftok(<base>, 'T')` | trap → daemon | `struct trap_msg { long mtype; char json[TRAP_MSG_MAX]; }` (mtype 1 = event, 2 = session start, 3 = session end) |
| POSIX shm `/haetae_stats` + sem `/haetae_stats_lock` | daemon → CLI, HTTP | active sessions, sessions today, bait username login attempts, last 10 session ids |
| File `<base>/log/<session>.jsonl` | daemon → CLI | raw events (append-only) |
| Fallback | trap alone | With no daemon (`msgget` fails) trap writes `<base>/spool/<session>.jsonl` itself |

## Safety rules
1. trap **never execs attacker input**. `fork` is used only to start llm_helper.
2. trap runs as the unprivileged decoy account, with CPU, file size and process count limited by `setrlimit`.
3. Paths outside the decoy directory are blocked (`..` and absolute paths are mapped inside the fake root).
4. Network commands (wget, curl, nc, ssh) only record the URL or host and print fake output.
5. No hack-back (attacking the attacker's systems). Only an AI-agent canary notice is used.

## Changes made during implementation
- Data folder: `<base>/template`, `profile.conf`, `sessions/<id>/root`, `spool/`, `log/` (header of `include/trap.h`). Event logs live in `<base>/log`.
- Msg queue message size 2048 (`TRAP_MSG_MAX`), mode 0622 (the decoy account can send without group setup).
- The pid file is `<base>/haetaed.pid`.
- The HTTP API `/api/trap/{stats,sessions,sessions/<id>}` lives in `haetae --serve` (same server as `/api/ask`), not in the daemon. `/api/trap/live` was replaced by 1-second session polling.
- Exec mode (`ssh host 'cmd'`) continues the same session and decoy folder when the same IP returns within 10 minutes (so an AI agent's back-to-back commands are analysed as one session).
- trap computes three AI signals (reaction to the canary notice, input-gap coefficient of variation < 0.35, repeated `2>/dev/null` and chains) and sends them as `ai` (0–3).
- Dashboard (14): a "🍯 Honeypot" tab next to analysis (stats every 2 s, session list every 2 s, selected session every 1 s, AI analysis button via `/api/ask`).
- The fake shell handles the syntax agents use in C: `; && || |`, redirects, `for…done`, `if…fi`, `{ }`, `!`, `[ ]`/`test`, variable assignment and `$VAR`, `~`, globs,
  `find -name/-iname/-o/-maxdepth/-exec`, `grep` regexes (-E/-F/-r/-l/-H/-o/-c…). In SSH sessions, unsupported commands use the built-in fallback. LLM output can be tried in the developer `--local` mode with a key set.
- Ubuntu already has the system account `backup` (uid 34, home /var/backups). `trap-install` moves its home to /home/backup and sets its shell to trap.
- The AI attack agent (`lab/ai-attacker`, `make lab/ai-attacker`) is a measurement tool and not part of the default build or the lab image; `lab/bench.sh` compiles it inside a throwaway lab container for each run.
