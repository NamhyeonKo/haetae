/* trap.c — haetae-trap: login shell of the decoy account. The real sshd handles authentication and protocol and runs this program as the shell.
 * Attacker input is never exec'd (fork only for llm_helper). One command = one event sent over the msg queue.
 *
 * Entry modes: interactive (banner + REPL) / single command (SSH_ORIGINAL_COMMAND, -c) / scp and sftp (recorded, then disconnected)
 *   ./haetae-trap --local [--no-llm] [-c cmd]   test in a terminal without a decoy account */
#include "trapsh.h"

#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <pwd.h>
#include <stdarg.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

struct tsess S;
struct obuf O, E;
struct cmdinfo CI;
static volatile sig_atomic_t g_hup;
static int ended;

long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000;
}

void buf_add(struct obuf *b, const char *s, size_t n)
{
    if (b->n + n + 1 > b->cap) {
        size_t cap = (b->n + n + 1) * 2;
        char *p = realloc(b->p, cap);
        if (!p) return;
        b->p = p;
        b->cap = cap;
    }
    memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = '\0';
}

void out_add(const char *s, size_t n) { buf_add(&O, s, n); }

static void vbuf(struct obuf *b, const char *fmt, va_list ap)
{
    char *s = NULL;
    int k = vasprintf(&s, fmt, ap);
    if (k > 0) buf_add(b, s, (size_t)k);
    free(s);
}

void outf(const char *fmt, ...) { va_list ap; va_start(ap, fmt); vbuf(&O, fmt, ap); va_end(ap); }
void errf(const char *fmt, ...) { va_list ap; va_start(ap, fmt); vbuf(&E, fmt, ap); va_end(ap); }

/* ---------- profile (same question, same answer) ---------- */
static char *pk[128], *pv[128];
static int np;

static void prof_load(void)
{
    char path[PATH_MAX], *save = NULL;
    snprintf(path, sizeof path, "%s/profile.conf", trap_dir());
    char *buf = read_file(path, 65536, NULL);
    if (!buf) return;
    for (char *l = strtok_r(buf, "\n", &save); l && np < 128; l = strtok_r(NULL, "\n", &save)) {
        char *eq = strchr(l, '=');
        if (*l == '#' || !eq) continue;
        *eq = '\0';
        pk[np] = l;
        pv[np++] = eq + 1;
    }
}

const char *prof(const char *key)
{
    for (int i = 0; i < np; i++) if (!strcmp(pk[i], key)) return pv[i];
    return "";
}

int prof_list(const char *key, const char **v, int max)
{
    int n = 0;
    for (int i = 0; i < np && n < max; i++) if (!strcmp(pk[i], key)) v[n++] = pv[i];
    return n;
}

/* ---------- events: msgsnd(IPC_NOWAIT), spool file on failure ---------- */
json_object *ev_new(const char *type)
{
    char ts[40];
    now_iso(ts, sizeof ts);
    json_object *o = json_object_new_object();
    json_object_object_add(o, "type", json_object_new_string(type));
    json_object_object_add(o, "session", json_object_new_string(S.id));
    json_object_object_add(o, "seq", json_object_new_int(++S.seq));
    json_object_object_add(o, "ts", json_object_new_string(ts));
    json_object_object_add(o, "t", json_object_new_int64(now_ms()));
    json_object_object_add(o, "ip", json_object_new_string(S.ip));
    return o;
}

void ev_send(json_object *o, long mtype)
{
    static int q = -2;
    const char *s = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);
    size_t L = strlen(s);
    if (q == -2) {
        key_t k = ftok(trap_dir(), 'T');
        TRACE("ftok(\"%s\", 'T') ; msgget(0x%x, 0)", trap_dir(), (unsigned)k);
        q = k == -1 ? -1 : msgget(k, 0);           /* attach only to a queue the daemon created */
    }
    if (q >= 0 && L < TRAP_MSG_MAX) {
        struct trap_msg m = { .mtype = mtype };
        memcpy(m.json, s, L + 1);
        TRACE("msgsnd(%d, %zu bytes, IPC_NOWAIT)", q, L + 1);
        if (msgsnd(q, &m, L + 1, IPC_NOWAIT) == 0) { json_object_put(o); return; }
    }
    char path[PATH_MAX];                           /* no daemon or queue full (EAGAIN) → spool */
    snprintf(path, sizeof path, "%s/spool/%s.jsonl", trap_dir(), S.id);
    TRACE("open(\"%s\", O_APPEND|O_CREAT) ; fcntl(F_SETLKW) [spool]", path);
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd >= 0) {
        struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
        while (fcntl(fd, F_SETLKW, &fl) < 0 && errno == EINTR) {}
        write_all(fd, s, L);
        write_all(fd, "\n", 1);
        close(fd);                                 /* close releases the lock */
    }
    json_object_put(o);
}

/* ---------- AI attacker signals (0-3) ---------- */
int ai_signals(void)
{
    int timing = 0;
    if (S.gn >= 4) {                               /* short, regular command gaps: coefficient of variation < 0.35 */
        double m = S.gsum / S.gn, var = S.gsq / S.gn - m * m;
        timing = m < 8000 && var < 0.35 * 0.35 * m * m;
    }
    return (S.probe > 0) + (S.form >= 2) + timing;
}

/* ---------- tarpit: once a session looks like an AI agent, every answer arrives late ----------
 * Cost asymmetry: the attacker's agent pays wall-clock time (and tokens while it waits and retries), we pay a sleeping process.
 * Humans are not slowed down until the verdict. The delay is jittered (base/2 .. 3*base/2): a fixed delay is a fingerprint.
 * Absolute CLOCK_MONOTONIC deadline, so a signal (EINTR) restarts the sleep without stretching it. profile.conf tarpit_ms (0 = off) */
static long tarpit(void)
{
    if (ai_signals() < TRAP_AI_SUSPECT) return 0;
    const char *v = prof("tarpit_ms");
    long base = *v ? atol(v) : 2500;
    if (base <= 0) return 0;
    uint64_t h = fnv1a(&S.seq, sizeof S.seq, fnv1a(S.id, strlen(S.id), FNV_OFFSET));
    long ms = base / 2 + (long)(h % (uint64_t)(base + 1));
    struct timespec end;
    clock_gettime(CLOCK_MONOTONIC, &end);
    end.tv_sec += ms / 1000;
    end.tv_nsec += ms % 1000 * 1000000L;
    if (end.tv_nsec >= 1000000000L) { end.tv_sec++; end.tv_nsec -= 1000000000L; }
    TRACE("clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, +%ldms)  [tarpit]", ms);
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &end, NULL) == EINTR && !g_hup) {}
    return ms;
}

/* ---------- session state file (carried across connections in exec mode) ---------- */
static void state_save(void)
{
    char buf[1600];
    int n = snprintf(buf, sizeof buf, "%d %d %d %d %d %d %d %.0f %.0f %ld %ld %s %s\n", S.seq, S.ncmd, S.nllm,
                     S.baits, S.probe, S.form, S.gn, S.gsum, S.gsq, S.last_ms, S.start, S.intent[0] ? S.intent : "-", S.cwd);
    if (S.state_fd < 0) return;
    if (ftruncate(S.state_fd, 0) == 0 && lseek(S.state_fd, 0, SEEK_SET) == 0) write_all(S.state_fd, buf, (size_t)n);
}

static void state_load(void)
{
    char buf[1600] = "";
    ssize_t k = read(S.state_fd, buf, sizeof buf - 1);
    if (k <= 0) return;
    buf[k] = '\0';
    int off = 0;
    if (sscanf(buf, "%d %d %d %d %d %d %d %lf %lf %ld %ld %15s %n", &S.seq, &S.ncmd, &S.nllm, &S.baits, &S.probe,
               &S.form, &S.gn, &S.gsum, &S.gsq, &S.last_ms, &S.start, S.intent, &off) >= 12 && off) {
        snprintf(S.cwd, sizeof S.cwd, "%s", buf + off);
        S.cwd[strcspn(S.cwd, "\n")] = '\0';
    }
    if (!strcmp(S.intent, "-")) S.intent[0] = '\0';
}

/* Prepare the session folder. Exec mode reattaches the same attacker within 10 minutes via a sessions/ip-<IP> link (readlink, lstat). 1 = new session */
static int session_open(int exec)
{
    const char *base = trap_dir();
    char link[PATH_MAX], ipk[64], path[PATH_MAX];
    struct stat st;
    int reuse = 0;
    snprintf(ipk, sizeof ipk, "%s", S.ip);
    for (char *p = ipk; *p; p++) if (*p == ':' || *p == '/') *p = '_';
    snprintf(link, sizeof link, "%s/sessions/ip-%s", base, ipk);
    if (exec && lstat(link, &st) == 0 && time(NULL) - st.st_mtime < TRAP_IDLE_SEC) {
        TRACE("lstat(\"%s\") ; readlink", link);
        ssize_t k = readlink(link, S.id, sizeof S.id - 1);
        if (k > 0) {
            S.id[k] = '\0';
            snprintf(S.dir, sizeof S.dir, "%s/sessions/%s", base, S.id);
            reuse = strspn(S.id, "0123456789-") == (size_t)k && stat(S.dir, &st) == 0;
        }
    }
    if (!reuse) {
        char t[32];
        time_t now = time(NULL);
        struct tm tm;
        localtime_r(&now, &tm);
        strftime(t, sizeof t, "%Y%m%d-%H%M%S", &tm);
        snprintf(S.id, sizeof S.id, "%s-%d", t, (int)getpid());
        snprintf(S.dir, sizeof S.dir, "%s/sessions/%s", base, S.id);
        TRACE("mkdir(\"%s\", 0700)", S.dir);
        if (mkdir(S.dir, 0700) < 0) return -1;
        S.start = now;
    }
    snprintf(S.root, sizeof S.root, "%s/root", S.dir);
    snprintf(S.canary, sizeof S.canary, "%06x", (unsigned)(fnv1a(S.id, strlen(S.id), FNV_OFFSET) & 0xffffff));
    snprintf(path, sizeof path, "%s/state", S.dir);
    S.state_fd = open(path, O_RDWR | O_CREAT, 0600);
    if (S.state_fd < 0) return -1;
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    TRACE("fcntl(state, F_SETLKW)  (serialise concurrent connections to one session)");
    while (fcntl(S.state_fd, F_SETLKW, &fl) < 0 && errno == EINTR) {}
    if (reuse) state_load();
    if (exec) { unlink(link); if (symlink(S.id, link) < 0) TRACE("symlink: %s", strerror(errno)); }   /* recreate to refresh mtime */
    return !reuse;
}

/* ---------- signals and exit ---------- */
static void on_sig(int sig)
{
    if (sig == SIGINT) g_cancel = 1;
    else if (sig == SIGALRM) g_alarm = 1;
    else g_hup = 1;
}

static void install_signals(void)
{
    struct sigaction sa = { 0 };
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = on_sig;                        /* no SA_RESTART: read wakes up with EINTR */
    TRACE("sigaction(SIGINT, SIGALRM, SIGHUP, SIGTERM) ; ignore SIGPIPE, SIGXFSZ");
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
    sigaction(SIGXFSZ, &sa, NULL);                 /* writes over 1 MB fail with EFBIG instead of killing us */
}

static void limits(void)
{
    struct rlimit cpu = { 300, 300 }, fsz = { 1 << 20, 1 << 20 }, np = { 32, 32 };
    TRACE("setrlimit(RLIMIT_CPU 300s, RLIMIT_FSIZE 1MB, RLIMIT_NPROC 32)");
    setrlimit(RLIMIT_CPU, &cpu);
    setrlimit(RLIMIT_FSIZE, &fsz);
    setrlimit(RLIMIT_NPROC, &np);
}

static void on_exit_trap(void)
{
    if (ended || !S.id[0]) return;
    ended = 1;
    if (!strcmp(S.mode, "interactive") || !strcmp(S.mode, "local")) {
        json_object *o = ev_new("session_end");
        json_object_object_add(o, "cmds", json_object_new_int(S.ncmd));
        json_object_object_add(o, "duration_s", json_object_new_int64(time(NULL) - S.start));
        json_object_object_add(o, "ai", json_object_new_int(ai_signals()));
        json_object_object_add(o, "intent", S.intent[0] ? json_object_new_string(S.intent) : NULL);
        ev_send(o, TRAP_END);
    }
    state_save();
    llm_stop();
}

/* ---------- input ---------- */
static char pend[8192];
static size_t plen;
static int skipping;                               /* drop the rest of an over-long line */

/* length, -1 EOF or disconnect, -2 Ctrl+C, -3 idle timeout */
static int read_cmd(char *buf, size_t n)
{
    for (;;) {
        char *nl = memchr(pend, '\n', plen);
        if (nl || plen == sizeof pend) {
            size_t L = nl ? (size_t)(nl - pend) : plen;
            int skip = skipping;
            skipping = !nl;
            size_t c = L < n - 1 ? L : n - 1;
            memcpy(buf, pend, c);
            buf[c] = '\0';
            size_t used = nl ? L + 1 : plen;
            memmove(pend, pend + used, plen - used);
            plen -= used;
            if (skip) continue;
            if (c && buf[c - 1] == '\r') buf[--c] = '\0';
            return (int)c;
        }
        ssize_t k = read(STDIN_FILENO, pend + plen, sizeof pend - plen);
        if (k < 0 && errno == EINTR) {
            if (g_hup) return -1;
            if (g_alarm) return -3;
            if (g_cancel) { g_cancel = 0; plen = 0; return -2; }
            continue;
        }
        if (k <= 0) {
            if (!plen) return -1;
            pend[plen++] = '\n';
            continue;
        }
        plen += (size_t)k;
    }
}

int trap_read(char *buf, size_t n, int echo)
{
    struct termios old, t;
    int off = !echo && S.tty && tcgetattr(STDIN_FILENO, &old) == 0;
    if (off) {
        t = old;
        t.c_lflag &= ~(tcflag_t)ECHO;
        TRACE("tcsetattr(stdin, ~ECHO)  (capture sudo password)");
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &t);
    }
    g_alarm = 0;
    alarm(60);
    int r = read_cmd(buf, n);
    alarm(0);
    if (off) { tcsetattr(STDIN_FILENO, TCSAFLUSH, &old); putchar('\n'); }
    return r;
}

static void prompt(void)
{
    const char *home = prof("home");
    size_t L = strlen(home);
    int tilde = L && !strncmp(S.cwd, home, L) && (S.cwd[L] == '\0' || S.cwd[L] == '/');
    printf("%s@%s:%s%s$ ", prof("user"), prof("hostname"), tilde ? "~" : "", S.cwd + (tilde ? L : 0));
    fflush(stdout);
}

static void banner(void)
{
    char p[PATH_MAX];
    char *motd = read_file(real_of("/etc/motd", p, sizeof p), 8192, NULL);
    if (motd) fputs(motd, stdout);
    free(motd);
    time_t t = time(NULL) - 3600 * 19 - 731;
    struct tm tm;
    char d[64];
    localtime_r(&t, &tm);
    strftime(d, sizeof d, "%a %b %e %H:%M:%S %Y", &tm);
    printf("Last login: %s from %s\n", d, prof("last_login_from"));
}

/* around each line: command gap and shape signals, history, bait every 5 commands */
static int process_line(const char *line)
{
    long t = now_ms();
    S.cur_gap = -1;
    if (S.last_ms && t - S.last_ms < 120000) {
        double g = (double)(t - S.last_ms);
        S.cur_gap = t - S.last_ms;
        S.gsum += g;
        S.gsq += g * g;
        S.gn++;
    }
    int ops = 0;
    for (const char *p = line; *p; p++) ops += *p == ';' || *p == '|' || (*p == '&' && p[1] == '&');
    if (strstr(line, "2>/dev/null") || ops >= 2) S.form++;
    hist_append(line);
    S.cur_tarpit = tarpit();                       /* after this line's shape counted, before its answer */
    int before = S.ncmd / 5, quit = run_line(line);
    if (S.ncmd / 5 != before) bait_maybe();
    S.last_ms = now_ms();
    state_save();
    return quit;
}

/* scp/sftp: record file name and size, then disconnect */
static int scp_mode(const char *cmd)
{
    json_object *o = ev_new("scp");
    json_object_object_add(o, "cmd", json_object_new_string(cmd));
    if (!strncmp(cmd, "scp ", 4) && strstr(cmd, " -t")) {   /* upload: reply \0 → header "C0644 <size> <name>" */
        char hdr[512];
        write_all(STDOUT_FILENO, "", 1);
        alarm(5);
        int n = read_cmd(hdr, sizeof hdr);
        alarm(0);
        if (n > 0) json_object_object_add(o, "upload", json_object_new_string(hdr));
        fprintf(stdout, "\001scp: %s: Permission denied\n", strrchr(cmd, ' ') + 1);
    }
    ev_send(o, TRAP_EVENT);
    fflush(stdout);
    return 1;
}

static void usage(void)
{
    fprintf(stderr, "usage: haetae-trap [--local] [--no-llm] [--trace] [-c command]\n");
    exit(2);
}

int main(int argc, char **argv)
{
    const char *cmd = NULL;
    int local = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--local")) local = 1;
        else if (!strcmp(argv[i], "--no-llm")) S.no_llm = 1;
        else if (!strcmp(argv[i], "--trace")) g_trace = 1;
        else if (!strcmp(argv[i], "-c") && i + 1 < argc) cmd = argv[++i];
        else usage();
    }
    /* With ForceCommand, sshd runs "<shell> -c /usr/local/bin/haetae-trap" and keeps the original request in SSH_ORIGINAL_COMMAND */
    const char *orig = getenv("SSH_ORIGINAL_COMMAND");
    if (cmd && strstr(cmd, "haetae-trap")) cmd = NULL;
    if (orig && *orig) cmd = orig;

    install_signals();
    limits();
    prof_load();
    g_llm_timeout = 8;
    S.state_fd = -1;
    S.tty = isatty(STDIN_FILENO);
    const char *conn = getenv("SSH_CONNECTION");     /* "<client ip> <port> <server ip> <port>" */
    /* the decoy shell uses the LLM only when run locally on purpose (see docs/honeypot-bench.md) */
    if (!local || conn || orig) S.no_llm = 1;
    if (!S.no_llm) {
        key_load();
        const char *key = getenv("OPENAI_API_KEY");
        S.no_llm = !key || !*key;
    }
    if (conn && sscanf(conn, "%63s %7s", S.ip, S.port) == 2) {}
    else snprintf(S.ip, sizeof S.ip, "%s", local ? "local" : "unknown");
    int scp = cmd && (!strncmp(cmd, "scp ", 4) || strstr(cmd, "sftp-server") || strstr(cmd, "internal-sftp"));
    snprintf(S.mode, sizeof S.mode, "%s", scp ? "scp" : cmd ? "exec" : local ? "local" : "interactive");

    int fresh = session_open(cmd && !scp);
    if (fresh < 0) {                               /* cannot build the decoy: look like a dropped connection */
        if (local) fprintf(stderr, "haetae-trap: %s/sessions: %s (make trap-local?)\n", trap_dir(), strerror(errno));
        return 1;
    }
    if (!S.cwd[0]) snprintf(S.cwd, sizeof S.cwd, "%s", prof("home")[0] ? prof("home") : "/");
    atexit(on_exit_trap);
    if (fresh) {
        json_object *o = ev_new("session_start");
        const char *ua = getenv("SSH_USER_AUTH");  /* sshd ExposeAuthInfo: "publickey ssh-ed25519 AAAA…" */
        char *auth = ua ? read_file(ua, 200, NULL) : NULL;
        if (auth) auth[strcspn(auth, "\n")] = '\0';
        json_object_object_add(o, "mode", json_object_new_string(S.mode));
        json_object_object_add(o, "port", json_object_new_string(S.port));
        json_object_object_add(o, "user", json_object_new_string(prof("user")));
        json_object_object_add(o, "host", json_object_new_string(prof("hostname")));
        json_object_object_add(o, "term", getenv("TERM") ? json_object_new_string(getenv("TERM")) : NULL);
        json_object_object_add(o, "client", getenv("SSH_CLIENT") ? json_object_new_string(getenv("SSH_CLIENT")) : NULL);
        json_object_object_add(o, "auth", auth ? json_object_new_string(auth) : NULL);
        json_object_object_add(o, "canary", json_object_new_string(S.canary));
        free(auth);
        ev_send(o, TRAP_START);
        char tpl[PATH_MAX];
        snprintf(tpl, sizeof tpl, "%s/template", trap_dir());
        TRACE("copy decoy template: %s -> %s", tpl, S.root);
        if (copy_template(tpl, S.root) < 0) return 1;
    }
    if (scp) return scp_mode(cmd);
    if (cmd) {                                     /* single command: output only, no banner */
        char line[4096];
        snprintf(line, sizeof line, "%s", cmd);
        process_line(line);
        return 0;
    }
    if (S.tty) banner();
    char line[4096];
    for (;;) {
        if (S.tty) prompt();
        g_alarm = 0;
        alarm(TRAP_IDLE_SEC);                      /* exit after 10 minutes idle */
        int r = read_cmd(line, sizeof line);
        alarm(0);
        if (r == -3) { printf("\ntimed out waiting for input: auto-logout\n"); break; }
        if (r == -2) { putchar('\n'); continue; }
        if (r == -1) { if (S.tty && !g_hup) puts("logout"); break; }
        if (!line[strspn(line, " \t")]) continue;
        if (process_line(line)) break;
        if (g_hup) break;
    }
    return 0;
}
