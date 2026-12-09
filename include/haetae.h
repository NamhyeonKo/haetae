/* haetae.h — Haetae: server security analysis CLI. Declarations shared by every module. */
#ifndef HAETAE_H
#define HAETAE_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

struct json_object;

#define HAETAE_VERSION "0.2"
#define LINE_MAX_LEN 512          /* one result line = max size of one msg queue message */
#define LLM_DATA_MAX 4096         /* max tool output passed to the LLM (per call) */
#define MAX_AI_STEPS 8
#define MAX_CALLS_PER_STEP 6

/* ---- global state (util.c) ---- */
extern int g_trace;               /* --trace: print system calls to stderr */
extern int g_color;               /* use colors when stdout is a terminal */
extern int g_interactive;         /* stdin is a terminal (REPL raw mode) */
extern int g_think;               /* think mode: more reasoning, show its summary */
extern const char *g_authlog_path; /* --log, otherwise <root>/var/log/auth.log */
extern int g_ko;                  /* Korean messages (HAETAE_LANG=ko or LANG=ko_*), default English */
/* User-facing text in both languages. Both arms are literals, so gcc still checks printf formats. */
#define T(en, ko) (g_ko ? (ko) : (en))
void lang_init(void);
extern volatile sig_atomic_t g_cancel;  /* SIGINT */
extern volatile sig_atomic_t g_alarm;   /* SIGALRM */

void trace_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#define TRACE(...) do { if (g_trace) trace_printf(__VA_ARGS__); } while (0)

/* one result line: "<LEVEL>\t<tool>\t<target>\t<desc>" */
struct finding_list { char **v; int n, cap; };
void fl_add(struct finding_list *l, const char *line);
void fl_free(struct finding_list *l);
int  level_rank(const char *line);            /* HIGH=0 … INFO=3 */
const char *level_color(const char *level);
const char *color_reset(void);
void print_findings(const struct finding_list *l);
void split_finding(const char *line, char *buf, size_t n, char *f[4]);

typedef void (*emit_fn)(const char *level, const char *tool,
                        const char *target, const char *desc);
typedef void (*walk_fn)(const char *path, const struct stat *st, void *ctx);
int  walk_tree(const char *root, walk_fn fn, void *ctx);
const char *haetae_dir(void);                 /* ~/.haetae (0700) */
const char *uid_name(uid_t uid);
void now_iso(char *buf, size_t n);
void fmt_time(time_t t, char *buf, size_t n); /* 2026-12-01 10:30 */
uint64_t fnv1a(const void *p, size_t n, uint64_t h);
#define FNV_OFFSET 1469598103934665603ULL
int  write_all(int fd, const char *buf, size_t n);
char *read_file(const char *path, size_t max, size_t *len);  /* NUL-terminated, caller frees */
void key_load(void);                     /* OPENAI_API_KEY, else openai_key.key next to the executable → environment */

/* System file path. With HAETAE_ROOT=demo/root that directory is treated as / (demo and tests) */
const char *sys_path(const char *p, char *buf, size_t n);
int  sys_root_set(void);
/* Path argument of a tool in demo mode: absolute paths go under the fake root (one path space, like chroot) */
const char *arg_path(const char *p, char *buf, size_t n);
void strip_root(char *s);                     /* drop the fake-root prefix from a result string */
/* Reason if the command looks like download-and-run or a reverse shell, otherwise NULL */
const char *suspicious_cmd(const char *s);
int  in_tmp_dir(const char *p);               /* /tmp /var/tmp /dev/shm */
/* iterate passwd (<root>/etc/passwd under HAETAE_ROOT) */
struct passwd;
void pw_open(void);
struct passwd *pw_next(void);
void pw_close(void);

/* /proc/net/tcp{,6} */
struct sockent { char lip[48], rip[48]; unsigned lport, rport, st, uid; unsigned long inode; int v6, any, loop, rloop; };
int  net_read(struct sockent **out);          /* count, free(*out) */
int  net_owner(unsigned long inode, char *comm, size_t cn, char *exe, size_t en); /* pid or 0 */

/* ---- inspection tools (src/tools/) ---- all read-only (only hash init writes its baseline file) */
int tool_perm(int argc, char **argv, emit_fn emit);
int tool_suid(int argc, char **argv, emit_fn emit);
int tool_users(int argc, char **argv, emit_fn emit);
int tool_authlog(int argc, char **argv, emit_fn emit);
int tool_procs(int argc, char **argv, emit_fn emit);
int tool_ports(int argc, char **argv, emit_fn emit);
int tool_conns(int argc, char **argv, emit_fn emit);
int tool_hash(int argc, char **argv, emit_fn emit);
int tool_view(int argc, char **argv, emit_fn emit);
int tool_cron(int argc, char **argv, emit_fn emit);
int tool_ssh(int argc, char **argv, emit_fn emit);
int tool_recent(int argc, char **argv, emit_fn emit);
int tool_persist(int argc, char **argv, emit_fn emit);
int tool_sudoers(int argc, char **argv, emit_fn emit);
int tool_logins(int argc, char **argv, emit_fn emit);
int tool_cpu(int argc, char **argv, emit_fn emit);
int tool_trap_sessions(int argc, char **argv, emit_fn emit);
int tool_trap_replay(int argc, char **argv, emit_fn emit);
int tool_trap_stats(int argc, char **argv, emit_fn emit);
int tool_trap_iocs(int argc, char **argv, emit_fn emit);

/* ---- honeypot analysis (tools/trap.c): shared by the CLI tools and HTTP ---- */
struct trap_sum {
    char id[48], ip[64], mode[12], intent[16], auth[48], canary[8];
    long start, last;
    int cmds, bait, bait_account_attempts, ai, sudo, dl, rev, scp, probe, devnull, ended, active;
    double gap_ms, gap_sd;                    /* mean and stddev of command gaps (AI evidence) */
    long tarpit_ms;                           /* total tarpit delay served to this session */
};
int trap_summaries(struct trap_sum **out, int hours);   /* newest first, free(*out), -1 on error */
struct json_object *trap_events(const char *id);         /* session events, NULL with errno ENOENT if none */
struct trap_stats;
int trap_stats_read(struct trap_stats *out);             /* daemon shared memory, -1 = none */

/* fn == NULL: result-only local tool (filter, count) that reads session results without a child process */
/* arg: "path" | "session" | NULL — argument kind shown by the dashboard */
struct tool_def { const char *name; int (*fn)(int, char **, emit_fn); int needs_root; const char *arg;
                  const char *help, *help_ko; };
#define TOOL_HELP(t) T((t)->help, (t)->help_ko)
const struct tool_def *tool_find(const char *name);
const struct tool_def *tool_list(void);       /* array terminated by {NULL} */
/* Allow-list check. Stricter when from_ai (absolute paths, no hash init, view only reported files). 0 = ok */
struct chat;
int tool_validate(const char *name, int argc, char **argv, int from_ai, struct chat *c,
                  char *err, size_t errsz);

/* ---- result-only filters (filter.c) ---- */
int filter_validate(const char *name, int argc, char **argv, char *err, size_t errsz);
int local_tool(struct chat *c, const char *name, int argc, char **argv, struct finding_list *out);

/* ---- tool runner (runner.c) ---- */
struct tool_req { char name[16]; int argc; char *argv[3]; long ms; };
void runner_init(void);
/* out is the per-request result array (n entries). 0 ok, -1 error, -2 cancelled with Ctrl+C */
int run_tools_parallel(struct tool_req *reqs, int n, struct finding_list *out);
int run_tool(const char *name, int argc, char **argv, struct finding_list *out);
extern const char *const SCAN_TOOLS[];        /* default checks that take no arguments */

/* ---- LLM helper (llm.c) ---- */
struct msg { const char *role; char *content; };
struct llm_reply { char *text, *think; long in, out, ms; int redacted; };  /* redacted: number of masked secrets */
extern long g_in_tok, g_out_tok;
extern int g_llm_timeout;                       /* reply timeout in seconds (0 = default) */
int  llm_start(void);
void llm_stop(void);
/* 0 ok (unmasked reply), -1 error (err), -2 cancelled. label is the waiting message */
int  llm_request(struct msg *m, int n, int think, const char *label,
                 struct llm_reply *r, char *err, size_t errsz);
void llm_reply_free(struct llm_reply *r);
void llm_set_audit(const char *path);           /* save what the next request actually sent to this file ("" = off) */
double llm_cost(long in, long out);

/* ---- session files (chat.c) ----
 * ~/.haetae/sessions/<id>.jsonl, one line = one event, append-only.
 * Line 0 is the header (type=session). Compaction only appends a type=compaction line; nothing is deleted. */
struct chat {
    char id[48], path[4096];
    int fd;                               /* for writing, holds the session lock */
    struct json_object **e;               /* e[seq] */
    int n, cap;
};
void chat_init(struct chat *c);
int  chat_create(struct chat *c);             /* create file + header + latest link */
int  chat_load(struct chat *c, const char *id, char *err, size_t errsz);  /* id or "latest" */
void chat_close(struct chat *c);
int  chat_add(struct chat *c, struct json_object *entry);  /* add one line with seq and ts (creates the file if needed) */
int  chat_valid_id(const char *id);
const char *chat_type(struct chat *c, int i);
int  chat_last_compaction(struct chat *c);    /* index or -1 */
int  chat_is_target(struct chat *c, const char *path);  /* was this path reported by a tool (view allowed) */
struct json_object *chat_tool_entry(const char *by, const char *call, int blocked,
                                    const char *reason, long ms, const struct finding_list *fl);
void chat_list_print(int max);
struct json_object *chat_list_json(int max);
struct json_object *chat_read_json(const char *id);   /* whole file as an array (no lock) */

/* ---- reports and logs (report.c) ---- analysis result of one question */
#define MAX_ANALYSIS_STEPS 48
#define MAX_FIXES 8
struct analysis {
    char *question;                       /* NULL when run directly */
    char session[48];
    struct finding_list findings;
    char *steps[MAX_ANALYSIS_STEPS];
    int blocked[MAX_ANALYSIS_STEPS];
    int nsteps;
    char risk[8];
    char *summary, *answer;
    char *fixes[MAX_FIXES];
    int nfix;
    long in_tok, out_tok;
};
void analysis_free(struct analysis *a);
void analysis_add_step(struct analysis *a, const char *call, int blocked);
void log_event(const char *kind, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
int  report_save(struct analysis *a, char *id, size_t idsz, char *path, size_t pathsz);

/* ---- harness (harness.c) ---- */
/* Add the question to the session and analyse it. 0 done, 1 only the default checks ran, -1 failed, -2 cancelled. */
int harness_ask(struct chat *c, const char *question, struct analysis *a);
int harness_compact(struct chat *c, int keep_chars, int verbose);  /* 1 compacted, 0 nothing to do, -1 failed */
void harness_print_history(struct chat *c);

/* ---- REPL (repl.c) ---- */
int repl_run(const char *resume_id);
int read_line(const char *prompt, char *buf, size_t n);  /* length, -1 EOF, -2 Ctrl+C */

/* ---- web backend (http.c) ---- */
int http_serve(int port);

#endif
