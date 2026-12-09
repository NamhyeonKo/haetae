# Haetae

**English** | [한국어](docs/readme/README.ko.md)

**A Linux security tool that traps AI-driven attackers in a fake server, then records, analyzes and responds.**
Written in C. Built and tested on Ubuntu 24.04.

| Part | Binary | What it does |
| --- | --- | --- |
| Analysis CLI | `haetae` | Checks a server for signs of compromise. Ask in natural language and an LLM picks **read-only** inspection tools, runs them, and proposes a conclusion and fixes (FIX) |
| Decoy shell | `haetae-trap` | Login shell of a decoy account. A convincing fake shell that keeps attackers (humans and AI agents) busy and records every command |
| Collector daemon | `haetaed` | Stores decoy-shell events, keeps statistics and alerts on SSH login attempts using usernames from bait files |
| Dashboard | `frontend/` | Live replay of honeypot sessions, one-click AI analysis (React) |

```mermaid
flowchart LR
  A(["attacker"]) -- "ssh backup@" --> SSHD["sshd<br/>ForceCommand"]
  subgraph TRAP["haetae-trap · fake shell"]
    SH["shell.c<br/>parser · no exec of input"] --> BI["builtins.c · risky.c<br/>mimicked commands"]
    BI --> SB["sandbox.c<br/>per-session decoy root"]
  end
  SSHD --> SH
  SH -- "events" --> Q[["msg queue<br/>spool file if daemon down"]]
  Q --> D["haetaed<br/>store · stats · syslog alert"]
  AUTH[("auth.log")] -. "bait username login" .-> D
  D --> LOG[("log/*.jsonl")]
  D --> SHM[("shm stats")]

  O(["operator"]) --> CLI["haetae<br/>REPL · --tool · --serve"]
  WEB["Dashboard (React)"] -- "HTTP :8787" --> CLI
  CLI --> H["harness.c<br/>allow-listed tools only<br/>LLM loop"]
  H <--> LLM["llm.c → llm_helper<br/>masks IPs and home names"]
  LLM <--> OAI(("OpenAI<br/>Responses API"))
  H --> R["runner.c<br/>fork · nobody · rlimit<br/>results via msg queue"]
  R --> T["tools/*<br/>read-only checks"]
  T -. "trap_*" .-> LOG
  T -. "trap_stats" .-> SHM
```

Previous configuration: with an LLM available inside the SSH decoy shell, the test agent took the decoy credentials as real in **10 of 10 runs** and reported no suspicion ([docs/honeypot-bench.md](docs/honeypot-bench.md)).

**Design stance:** the LLM never faces the attacker; the attacker's AI pays (tarpit), the defender's AI works read-only behind the line. Comparison with Beelzebub, shelLM, Palisade's LLM Agent Honeypot and others: [docs/positioning.md](docs/positioning.md).

> ⚠️ **Install the honeypot only on a dedicated VM or container.** `make trap-install` changes `sshd_config`, the `backup` account and `/etc/shells`.
> `make trap-uninstall` reverts it. The analysis CLI (`haetae`) is read-only and safe to use on regular servers.
>
> Language: English by default. Set `HAETAE_LANG=ko` (or run under a `ko_*` locale) for Korean CLI messages, tool results, AI answers and dashboard. The honeypot shell always speaks English to attackers.

## Quick demo (one command)

On Ubuntu 24.04 after `make`: `./demo.sh` (no root, Docker or sshd changes; Korean output by default, `HAETAE_LANG=en ./demo.sh` for English).
With Docker only:

```bash
sh demo/run.sh                 # add OPENAI_API_KEY=... in front to include the AI analysis step
```

Builds a lab container, plants a compromised fake server, replays three attackers against the honeypot
(a human, an AI agent, a stolen-username login), and prints what Haetae found.
Then open **http://127.0.0.1:8787** for the dashboard. Clean up with `docker rm -f haetae-lab`.

---

## Contents

1. [Run directly on Linux (recommended)](#1-run-directly-on-linux-recommended)
2. [Run on Windows with Docker](#2-run-on-windows-with-docker)
3. [Run on macOS with Docker](#3-run-on-macos-with-docker)
4. [Usage](#4-usage)
5. [Layout](#5-layout)
6. [Safety principles](#6-safety-principles)
7. [Contributing](#7-contributing)

---

## 1. Run directly on Linux (recommended)

Tested on Ubuntu 24.04 (CI). Other recent Debian-based distributions should work but are not tested.

### 1-1. Install and build

```sh
sudo apt install build-essential libcurl4-openssl-dev libjson-c-dev netcat-openbsd
git clone https://github.com/NamhyeonKo/haetae.git haetae && cd haetae
make                       # → haetae, llm_helper, haetae-trap, haetaed
make demo-env && make test # regression tests (no API calls, about 30 s)
```

### 1-2. LLM key (optional)

Set the key in the environment of the analysis CLI or dashboard API. Without it, the CLI still shows inspection results. SSH decoy sessions use C emulation and bait templates. Developers can test model-generated output with the environment key and `haetae-trap --local`.

```sh
export OPENAI_API_KEY=sk-...
export HAETAE_MODEL=gpt-6-luna    # optional
```

### 1-3. Try the analysis CLI (no installation)

```sh
HAETAE_ROOT=demo/root ./haetae    # demo mode: inspects the compromise traces planted under demo/root
haetae> Any signs this server was breached recently?
haetae> /scan                     # 12 inspection tools in parallel (tool list: /help)
sudo ./haetae                     # inspect the real server
```

### 1-4. Try the honeypot (no account or sshd changes)

```sh
make trap-local
HAETAE_TRAP_DIR=trapdata ./haetae-trap --local         # the fake shell, as an attacker sees it
backup@prod-db-02:~$ cat app/.env                      # decoy credentials (a different canary per session)
backup@prod-db-02:~$ sudo -l                           # password prompt with echo off, input is captured
backup@prod-db-02:~$ exit
HAETAE_TRAP_DIR=trapdata ./haetae                      # as the operator: /trap_sessions, /trap_replay <id>
```

Without the daemon, events go to `trapdata/spool/`.

### 1-5. Deploy the honeypot (dedicated VM)

```sh
sudo make trap-demo        # decoy account backup/backup123 + sshd config + breadcrumb account web + start haetaed
                           #   (without breadcrumbs: sudo make trap-install && sudo ./haetaed)
# another terminal (attacker): ssh backup@<VM IP>     password backup123
sudo ./haetae              # operator: "analyze today's attackers" → ATT&CK stages, AI verdict, IOCs, FIX
journalctl -t haetaed      # alerts (/var/log/syslog if rsyslog is installed)
```

Everything the installer does is in [lab/install.sh](lab/install.sh):

- puts `haetae-trap` in `/usr/local/bin`;
- sets the shell of `backup` to the trap and its home to `/home/backup` (`backup` is a system account that ships with Ubuntu);
- adds a `Match User backup` block to `sshd_config`: ForceCommand, no forwarding or tunnels, and a banner with the AI-agent detection notice;
- creates the data directory `/var/lib/haetae`.

### 1-6. Dashboard (optional, Node.js 18+)

```sh
./haetae --serve                                  # API on 127.0.0.1:8787 (honeypot data needs sudo)
cd frontend && npm install && npm run dev         # http://localhost:5173/#trap
```

### 1-7. Uninstall

```sh
sudo make trap-uninstall          # restores sshd config, the backup account, removes the web account and binaries; keeps collected data
sudo sh lab/uninstall.sh --purge  # also deletes /var/lib/haetae
```

---

## 2. Run on Windows with Docker

Requires [Docker Desktop](https://www.docker.com/products/docker-desktop/) (WSL 2 backend).
Nothing is built on Windows itself: one lab container runs sshd, the decoy account, the daemon and the analysis API.
Commands below are for PowerShell.

### 2-1. Start the lab

```powershell
git clone https://github.com/NamhyeonKo/haetae.git haetae; cd haetae
docker network create haetae-net
docker build -f Dockerfile.lab -t haetae-lab .
$env:OPENAI_API_KEY = "sk-..."                    # optional
docker run -d --name lab --network haetae-net `
  -p 127.0.0.1:2222:22 -p 127.0.0.1:8787:8787 -e OPENAI_API_KEY haetae-lab
```

### 2-2. Attack and analyze

```powershell
ssh -p 2222 backup@127.0.0.1                      # attacker (password backup123; ssh ships with Windows 10+)
docker exec -it lab ./haetae                      # operator analysis CLI
docker exec -it lab sh -c "tail -f /var/log/syslog | grep haetaed"   # live alerts
```

### 2-3. Dashboard (Node.js 18+ on Windows)

```powershell
cd frontend; npm install; npm run dev             # http://localhost:5173/#trap
```

### 2-4. Clean up

```powershell
docker rm -f lab; docker network rm haetae-net
```

> Rebuilding the lab image changes the container's SSH host key. If `ssh` warns about it, run `ssh-keygen -R "[127.0.0.1]:2222"` and reconnect.
>
> Line endings: `.gitattributes` keeps every file LF. A `.sh` file copied in with CRLF will not run inside the container.

---

## 3. Run on macOS with Docker

Haetae is **Linux-only** (System V message queues, `/proc`, sshd configuration), so it does not build natively on macOS.
Use [Docker Desktop for Mac](https://www.docker.com/products/docker-desktop/) to run it in an Ubuntu 24.04 container.
The same commands work on Apple Silicon and Intel (images are built for your architecture).

### 3-1. Regression tests

```sh
docker build -t haetae-dev .                      # development image (build tools only)
docker run --rm -v "$PWD":/src haetae-dev bash -c \
  'cp -r /src /w && cd /w && make && make demo-env && make test'
```

The sources are copied to `/w` inside the container before building, so no binaries end up in your macOS checkout.
Build from the copy, not on the bind mount itself: Docker Desktop bind mounts do not enforce `fcntl` locks between processes, so the daemon's single-instance test fails there.

### 3-2. Try the analysis CLI

```sh
docker run --rm -it -p 127.0.0.1:8787:8787 -v "$PWD":/src haetae-dev bash
# inside the container
cp -r /src /w && cd /w && make && make demo-env
HAETAE_ROOT=demo/root ./haetae                    # for the dashboard API: HAETAE_BIND=0.0.0.0 HAETAE_ROOT=demo/root ./haetae --serve
```

### 3-3. Honeypot lab

Uses the same `Dockerfile.lab` as the Windows section.

```sh
docker network create haetae-net
docker build -f Dockerfile.lab -t haetae-lab .
export OPENAI_API_KEY=sk-...                      # optional
docker run -d --name lab --network haetae-net \
  -p 127.0.0.1:2222:22 -p 127.0.0.1:8787:8787 -e OPENAI_API_KEY haetae-lab

ssh -p 2222 backup@127.0.0.1                      # attacker (password backup123)
docker exec -it lab ./haetae                      # operator analysis CLI
cd frontend && npm install && npm run dev         # dashboard http://localhost:5173/#trap (Node.js 18+)
```

### 3-4. Clean up

```sh
docker rm -f lab; docker network rm haetae-net
```

---

## 4. Usage

### Analysis CLI (`haetae`)

| Input | Action |
| --- | --- |
| A natural-language question | The LLM runs only allow-listed inspection tools and answers as `RISK / SUMMARY / FINDINGS / FIX` |
| `/<tool> [args]` | Run a tool directly: `authlog logins ssh procs cpu ports conns cron persist users sudoers recent hash perm suid view` |
| `/trap_sessions [hours]` `/trap_replay <id>` `/trap_iocs <id>` `/trap_stats` | Honeypot analysis |
| `/sessions` `/resume <id>` `/history` `/think on` | Sessions and think mode |

- CLI and web show FIX as proposals for review.
- Add `--trace` to print instrumented system calls to stderr, prefixed with `[trace]`.

Run a single tool for shell pipelines:

```sh
HAETAE_ROOT=demo/root ./haetae --tool users | awk -F '\t' '$1 == "HIGH"'
```

Each stdout line is `LEVEL<TAB>tool<TAB>target<TAB>desc`. Diagnostics go to stderr. In demo mode, the process and network tools identify the live `/proc` as their source.

### What the decoy shell emulates

- **Handled in C**: `ls cd cat head tail grep (regex) find (-o -maxdepth -exec) ps id uname w history echo printf env which`, plus shell syntax `; && || |`, redirections, `for…done`, `if…fi`, `{ }`, `[ ]`, variables and globs.
- **Risky commands are only imitated**: `wget curl` (empty file), `sudo su` (password captured), `./x` (segfault), `ssh nc telnet` (timeout), reverse shells, fork bombs.
- **Anything else**: SSH sessions return `command not found` for unsupported commands. A developer can test LLM output with `--local` and the environment key.
- **Adaptive bait**: every 5 commands, SSH sessions use built-in rules to infer intent and select a bait template with a canary token.
- **Three AI-agent signals**: reacting to the detection notice, a regular input rhythm, and machine-like command shapes.
- **Tarpit**: once two signals fire, every answer is delayed (`tarpit_ms` in `profile.conf`, jittered). The attacker's agent pays in time and tokens; we pay a sleeping process.

### Main environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `OPENAI_API_KEY` | – | LLM key for analysis CLI, dashboard API or developer `--local` tests. Without it, `haetae` reads `openai_key.key` (the key alone, `chmod 600`) next to the executable. Never commit it (gitignored, never copied into images). |
| `HAETAE_MODEL` | `gpt-6-luna` | Model |
| `HAETAE_LANG` | from `LANG` | `ko` for Korean output and dashboard, anything else for English |
| `HAETAE_ROOT` | – | Fake root for the analysis CLI demo (`demo/root`) |
| `HAETAE_TRAP_DIR` | `/var/lib/haetae` | Honeypot data directory |
| `HAETAE_AUTHLOG` | `/var/log/auth.log` | SSH log the daemon checks for matching bait usernames |
| `HAETAE_BIND` | `127.0.0.1` | `--serve` bind address (`0.0.0.0` to reach it from outside a container) |

---

## 5. Layout

```text
include/          haetae.h (analysis CLI), trap.h (honeypot IPC contract and event format)
src/              analysis CLI: main, repl, harness (agent loop, allow-list, FIX), llm, runner, http, chat, report …
src/tools/        read-only inspection tools (one tool per file; trap.c = honeypot analysis)
src/trap/         decoy shell: trap (session, events) shell (parser, executor) builtins risky sandbox ai (LLM, bait)
src/daemon/       haetaed
helper/           llm_helper (process that talks to OpenAI, connected through pipes)
decoy/            decoy filesystem template and host profile
lab/              lab startup, install and uninstall scripts
demo/             analysis CLI demo environment and regression tests (test.sh, trap_test.sh)
frontend/         React dashboard
docs/spec/        design documents and the system-call map (10-syscall-map.md)
```

- **IPC**: XSI message queues (inspection findings and honeypot events), POSIX shared memory + semaphore (daemon statistics), fcntl record locks (jsonl, spool).
- **Event format**: the single source of truth is the table at the top of [include/trap.h](include/trap.h).
- **Daemon**: classic daemonization (double fork, pid-file lock).

---

## 6. Safety principles

1. The decoy shell **never executes attacker input**. In developer `--local` tests, `fork/exec` starts only `llm_helper`.
2. The decoy shell runs as an unprivileged account with `setrlimit` limits on CPU, file size and process count. File access is confined to the per-session decoy tree.
3. Network commands are recorded (URL, host) and never connect. sshd configuration also blocks forwarding and tunnels.
4. The analysis CLI's LLM can call only allow-listed read-only tools, and passwords, tokens and keys are masked in what is sent to the LLM.
5. The honeypot limits its response to recording events, raising alerts and proposing actions for the operator.

---

## 7. Contributing

- CI (GitHub Actions) builds with `-Werror` and runs the tests on Ubuntu 24.04.
- After a change: zero warnings from `make`, then `make demo-env && make test`. Tests make no API calls. For real-API scenarios run `make scenarios` (about $0.01).
- Coding rules: [AGENTS.md](AGENTS.md). Backend code is C only. Wrap new system calls in `TRACE()` and update the system-call map. New tools come with tests.
- Security issues: report privately, see [SECURITY.md](SECURITY.md). The credentials under `decoy/template/` are fake bait ([decoy/README.md](decoy/README.md)).
- Design docs: [docs/spec/](docs/spec/README.md); honeypot specs in [docs/spec/honeypot/](docs/spec/honeypot/README.md); attack scenarios in [docs/honeypot-scenarios.md](docs/honeypot-scenarios.md).
- When you change an event field, update the table in [include/trap.h](include/trap.h) and every reader it lists.


## License

[MIT](LICENSE)
