/* trap.h — IPC contract shared by the three honeypot programs (haetae-trap, haetaed, haetae).
 *
 *   <base>/template/          original fake filesystem (bait template)
 *   <base>/profile.conf       fake host profile
 *   <base>/sessions/<id>/     per-session state (root/ = fake root the attacker sees)
 *   <base>/spool/<id>.jsonl   events the trap writes itself when no daemon runs
 *   <base>/log/<id>.jsonl     events stored by the daemon (append-only)
 *   <base>/haetaed.pid        single-instance lock of the daemon
 * <base> = $HAETAE_TRAP_DIR or /var/lib/haetae
 *
 * ── Event format (one JSON line). Written by: trap (trap.c, shell.c, risky.c, sandbox.c, ai.c), daemon (bait_account_attempt)
 *    Read by: haetaed.c, tools/trap.c (CLI, HTTP), frontend/src/main.jsx. When a field changes, update this table and every reader.
 * common      type, session, seq, ts(ISO8601), t(epoch ms), ip
 * session_start  mode(interactive|exec|scp|local), port, user, host, term, client, auth("publickey …"|null), canary
 * cmd         cwd, cmd, engine(builtin|llm|cache|fallback), status, latency_ms, out_bytes, out(first 1000 chars),
 *             intent, bait(bait path read|null), risk(download|privesc|exec|lateral|c2|persist|destroy|…|null),
 *             ai(AI signals 0-3, cumulative per session), gap_ms(gap between input lines, first command of a line only),
 *             tarpit_ms(delay added before the answer once ai >= TRAP_AI_SUSPECT, first command of a line only)
 * bait        intent(PRESEED|CRED_HUNT|LATERAL|PRIV_ESC|EXFIL), file, canary|null, canary_users, engine
 * intent      intent, engine            (intents without bait: RECON, PERSIST, CRYPTO_MINING)
 * ai_signal   signal("policy_probe")
 * sudo_pw     value, cmd|attempt        (password typed by the attacker)
 * download    url, file
 * network     cmd(ssh|nc|telnet|…), host
 * reverse_shell_attempt  cmd, target
 * scp         cmd, upload("C0644 <size> <name>"|null)
 * session_end cmds, duration_s, ai, intent      (interactive only. An exec-mode session ends after TRAP_IDLE_SEC of silence)
 * bait_account_attempt user, same_ip, line  (auth.log username matched a bait account; older logs call it canary_used)
 *
 * The AI verdict uses only the ai value computed by the trap (daemon, CLI, HTTP and dashboard alike): ai >= TRAP_AI_SUSPECT */
#ifndef TRAP_H
#define TRAP_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>

#define TRAP_DIR_DEFAULT "/var/lib/haetae"
#define TRAP_MSG_MAX 2048                /* max size of one event JSON line (fake output is truncated) */
#define TRAP_SHM "/haetae_stats"
#define TRAP_SEM "/haetae_stats_lock"
#define TRAP_IDLE_SEC 600                /* a session with no events for this long is inactive */
#define TRAP_AI_SUSPECT 2                /* AI signals (0-3) at or above this mean an AI agent */
#define TRAP_BAIT_ACCOUNT_ATTEMPT "bait_account_attempt"

static inline int trap_is_bait_account_attempt(const char *type)
{
    return !strcmp(type, TRAP_BAIT_ACCOUNT_ATTEMPT) || !strcmp(type, "canary_used");
}

/* XSI msg queue: key = ftok(<base>, 'T'). mtype 1=event, 2=session start, 3=session end, 99=daemon stop */
enum { TRAP_EVENT = 1, TRAP_START = 2, TRAP_END = 3, TRAP_STOP = 99 };
struct trap_msg { long mtype; char json[TRAP_MSG_MAX]; };

/* POSIX shm statistics (written by the daemon, read by CLI and HTTP after sem_wait) */
struct trap_stats {
    int day;                             /* YYYYMMDD; today resets when it changes */
    int active, today, total;
    int cmds, baits, bait_account_attempts, ai_suspect, downloads, sudo_pw;
    char recent[10][48];                 /* recent session ids (0 = newest) */
};

static inline const char *trap_dir(void)
{
    const char *d = getenv("HAETAE_TRAP_DIR");
    return d && *d ? d : TRAP_DIR_DEFAULT;
}

/* statistics shm and sem names differ per data folder: /haetae_stats_<ftok key>
 * (so a test daemon never overwrites the real daemon's statistics). base is the same ftok folder as the msg queue */
static inline void trap_ipc_names(const char *base, char *shm, char *sem, size_t n)
{
    unsigned k = (unsigned)ftok(base, 'T');
    snprintf(shm, n, "%s_%x", TRAP_SHM, k);
    snprintf(sem, n, "%s_%x", TRAP_SEM, k);
}

#endif
