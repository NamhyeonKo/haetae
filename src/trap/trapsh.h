/* trapsh.h — internal declarations of haetae-trap
 *   trap.c     entry modes, session state, sending events (msgsnd/spool), input, output buffer
 *   shell.c    tokeniser and executor (lists, &&/||, { }, if, for, pipes, redirects)
 *   builtins.c mimicked commands (ls, cat, grep, find …) and the command table
 *   risky.c    mimicked risky commands (wget, sudo, ./x, nc, reverse shells …)
 *   sandbox.c  path sandbox, decoy-folder I/O, template copy
 *   ai.c       LLM output, cache and caps, intent classification and adaptive bait, history */
#ifndef TRAPSH_H
#define TRAPSH_H

#include "haetae.h"
#include "trap.h"

#include <limits.h>

struct json_object;

/* Session state. Exec mode (ssh host 'cmd') continues the same session when the same IP returns within 10 minutes */
struct tsess {
    char id[48], ip[64], port[8], mode[12];
    char dir[PATH_MAX], root[PATH_MAX];   /* <base>/sessions/<id> and its root/ (fake root) */
    char cwd[1024];                       /* path shown to the attacker */
    char canary[8];                       /* 6-character session hash */
    char intent[16];
    int seq, ncmd, nllm, baits;           /* baits: bits of intents already baited */
    int probe, form, gn;                  /* AI signals: canary-notice reaction, mechanical command shape, number of gap samples */
    double gsum, gsq;                     /* sum and sum of squares of command gaps (ms) */
    long last_ms;                         /* when the last output finished (epoch ms) */
    long cur_gap;                         /* input gap of this line (first cmd event only, -1 = none) */
    long cur_tarpit;                      /* tarpit delay added before this line's answer (ms, first cmd event only) */
    int tty, no_llm, state_fd;
    long start;
};
extern struct tsess S;

/* Output buffer: command output is collected here for pipes, redirects and events, then printed at the end.
 * O = stdout part, E = stderr part (dropped for 2>/dev/null, moved to O for 2>&1) */
struct obuf { char *p; size_t n, cap; };
extern struct obuf O, E;
void buf_add(struct obuf *b, const char *s, size_t n);
void out_add(const char *s, size_t n);                  /* = buf_add(&O, …) */
void outf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void errf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* extra information of one command (pipeline) → cmd event */
struct cmdinfo { const char *engine; char bait[256]; const char *risk; };
extern struct cmdinfo CI;

/* trap.c */
long now_ms(void);
struct json_object *ev_new(const char *type);
void ev_send(struct json_object *o, long mtype);
const char *prof(const char *key);              /* profile.conf value, "" if missing */
int  prof_list(const char *key, const char **v, int max);   /* several lines with the same key */
int  ai_signals(void);
int  trap_read(char *buf, size_t n, int echo);  /* read a line (echo=0: no echo, like a sudo password) */

/* sandbox.c — argument fake = absolute path as the attacker sees it */
int  fake_norm(const char *in, char *out, size_t n);        /* normalise to a fake absolute path ('..' stops at /) */
const char *real_of(const char *fake, char *buf, size_t n);
int  under(const char *p, const char *dir);
int  writable(const char *fake);                /* where the decoy account may write (home, /tmp …) */
int  denied(const char *fake);                  /* /root, /etc/shadow … */
int  system_area(const char *fake);             /* /usr, /proc … (invented by the LLM when missing) */
const char *owner_of(const char *fake);
int  f_lstat(const char *fake, struct stat *st);
char *f_read(const char *fake, size_t *len);    /* canary file → CI.bait, agent-policy → AI signal */
int  f_write(const char *fake, const char *data, size_t n, int append);
int  copy_template(const char *src, const char *dst);

/* shell.c */
int  run_line(const char *line);                /* handle one line (one event per command), 1 = exit */
int  can_llm(void);
const char *var_value(const char *name, char *buf, size_t n);
void ev_cmd(const char *text, const char *cwd0, long t0, int status);
void flush_out(void);

/* builtins.c, risky.c — mimicked commands: (argc, argv, pipe input) → exit code, output in O and E */
#define BI_LLM (-100)                           /* this command needs the LLM to look convincing */
#define BI_EXIT (-200)                          /* exit / logout */
#define MAXA 64
typedef int (*bfn)(int ac, char **av, const char *in, size_t inl);
bfn  find_builtin(const char *name);            /* a path (./x) gives b_execpath, unknown gives NULL */
int  b_true(int ac, char **av, const char *in, size_t inl);
int  b_wget(int, char **, const char *, size_t);
int  b_curl(int, char **, const char *, size_t);
int  b_sudo(int, char **, const char *, size_t);
int  b_su(int, char **, const char *, size_t);
int  b_chmod(int, char **, const char *, size_t);
int  b_execpath(int, char **, const char *, size_t);
int  b_sh(int, char **, const char *, size_t);
int  b_net(int, char **, const char *, size_t);
int  b_crontab(int, char **, const char *, size_t);
int  b_apt(int, char **, const char *, size_t);
int  special(const char *line);                 /* mimics reverse shell and fork bomb lines, 1 = handled */

/* ai.c */
int  llm_output(const char *cmd, char *engine_out);   /* output into O, 0 ok / -1 needs fallback */
void bait_maybe(void);                          /* intent classification every 5 commands → bait */
void hist_append(const char *cmd);
int  hist_recent(char *buf, size_t n, int max);

#endif
