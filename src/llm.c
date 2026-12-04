/* llm.c — starts the LLM helper process (llm_helper) with fork+execl and talks to it over two pipes.
 * Right before sending, sensitive values (last IP octet, /home/<account>) are masked as ***N tokens and restored in the reply. */
#include "haetae.h"

#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define LLM_TIMEOUT 40
#define LLM_TIMEOUT_THINK 75

long g_in_tok, g_out_tok;
int g_llm_timeout;                 /* 0 = default. haetae-trap uses 8 s */
static pid_t hpid = -1;
static int to_h = -1, from_h = -1;

double llm_cost(long in, long out) { return in * 0.10 / 1e6 + out * 0.50 / 1e6; }

/* ---------- helper process ---------- */
int llm_start(void)
{
    char path[PATH_MAX];
    ssize_t k = readlink("/proc/self/exe", path, sizeof path - 16);
    char *slash = k > 0 ? (path[k] = '\0', strrchr(path, '/')) : NULL;
    if (slash) strcpy(slash + 1, "llm_helper");
    else snprintf(path, sizeof path, "./llm_helper");

    int a[2], b[2];
    TRACE("pipe() x2 (main <-> llm_helper)");
    if (pipe(a) < 0) return -1;
    if (pipe(b) < 0) { close(a[0]); close(a[1]); return -1; }
    fflush(stdout);
    fflush(stderr);
    TRACE("fork() -> llm_helper");
    pid_t p = fork();
    if (p == 0) {
        TRACE("dup2(pipe, stdin/stdout) ; execl(\"%s\")", path);
        if (dup2(a[0], STDIN_FILENO) < 0 || dup2(b[1], STDOUT_FILENO) < 0) _exit(126);
        close(a[0]); close(a[1]); close(b[0]); close(b[1]);
        signal(SIGINT, SIG_IGN);        /* the main process handles terminal Ctrl+C */
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        execl(path, "llm_helper", (char *)NULL);
        _exit(127);
    }
    close(a[0]);
    close(b[1]);
    if (p < 0) { close(a[1]); close(b[0]); return -1; }
    to_h = a[1];
    from_h = b[0];
    hpid = p;
    return 0;
}

void llm_stop(void)
{
    if (hpid <= 0) return;
    close(to_h);
    close(from_h);
    TRACE("kill(%d, SIGTERM) ; waitpid(llm_helper)", (int)hpid);
    kill(hpid, SIGTERM);
    while (waitpid(hpid, NULL, 0) < 0 && errno == EINTR) {}
    hpid = -1;
    to_h = from_h = -1;
}

/* ---------- masking ---------- */
#define MASK_MAX 512
static char mask_orig[MASK_MAX][64];
static int nmask;

static int mask_id(const char *s, size_t n)
{
    if (n >= sizeof mask_orig[0]) n = sizeof mask_orig[0] - 1;
    for (int i = 0; i < nmask; i++)
        if (strlen(mask_orig[i]) == n && !memcmp(mask_orig[i], s, n)) return i + 1;
    if (nmask == MASK_MAX) return 0;
    memcpy(mask_orig[nmask], s, n);
    mask_orig[nmask][n] = '\0';
    return ++nmask;
}

struct sbuf { char *p; size_t n, cap; };

static void sb_add(struct sbuf *b, const char *s, size_t n)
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
static void sb_str(struct sbuf *b, const char *s) { sb_add(b, s, strlen(s)); }

/* length if a.b.c.d, otherwise 0 */
static size_t ipv4_len(const char *s, size_t *last)
{
    const char *p = s;
    for (int part = 0; part < 4; part++) {
        int digits = 0, v = 0;
        if (part == 3) *last = (size_t)(p - s);
        while (*p >= '0' && *p <= '9' && digits < 4) { v = v * 10 + (*p++ - '0'); digits++; }
        if (!digits || digits > 3 || v > 255) return 0;
        if (part < 3 && *p++ != '.') return 0;
    }
    if ((*p >= '0' && *p <= '9') || (*p == '.' && p[1] >= '0' && p[1] <= '9')) return 0;
    return (size_t)(p - s);
}

/* ---------- secret redaction ----------
 * Tool results quote command lines and config lines as evidence. Only the *values* of passwords, tokens and keys in them
 * become [REDACTED] (names stay, so the LLM can still tell that a plain-text password exists).
 * Every request goes through send_request(), so this is the single place = a text filter nothing bypasses. */
static int redactions;

#ifndef HAETAE_LLM_RAW                 /* the ai-attacker build does not include redaction at all */
static int is_word(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'; }
static int is_tokc(char c) { return is_word(c) || c == '/' || c == '+' || c == '='; }

/* a value is secret when its name contains one of these: DB_PASSWORD, api_key, --token, AUTH_SECRET … */
static int secret_name(const char *s, size_t n)
{
    static const char *w[] = { "pass", "pwd", "secret", "token", "apikey", "api_key", "api-key", "access_key",
                               "access-key", "private_key", "private-key", "credential", "auth_key", NULL };
    char low[64];
    if (!n || n >= sizeof low) return 0;
    for (size_t i = 0; i < n; i++) low[i] = (char)(s[i] >= 'A' && s[i] <= 'Z' ? s[i] + 32 : s[i]);
    low[n] = '\0';
    for (int i = 0; w[i]; i++) if (strstr(low, w[i])) return 1;
    return 0;
}

/* keys recognised by prefix: sk-…, ghp_…, AKIA…, xoxb-…, AIza…, glpat-… (followed by 16+ characters) */
static size_t known_key(const char *p)
{
    static const char *pre[] = { "sk-", "ghp_", "gho_", "ghs_", "ghu_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "AKIA", "AIza", NULL };
    for (int i = 0; pre[i]; i++) {
        size_t L = strlen(pre[i]), k = L;
        if (strncmp(p, pre[i], L)) continue;
        while (is_word(p[k])) k++;
        if (k - L >= 16) return k;
    }
    return 0;
}

static char *redact_text(const char *in)
{
    struct sbuf b = { 0 };
    sb_str(&b, "");
    const char *line_start = in;
    int next_secret = 0;                         /* the previous word was an option like --password: the next word is secret */
    for (const char *p = in; *p;) {
        if (p == in || p[-1] == '\n') line_start = p;
        if (!strncmp(p, "-----BEGIN", 10)) {    /* PRIVATE KEY blocks up to the END line */
            const char *pk = strstr(p, "PRIVATE KEY-----");
            if (pk && (size_t)(pk - p) < strcspn(p, "\n")) {
                const char *end = strstr(pk + 16, "-----END");
                const char *tail = end ? strstr(end, "PRIVATE KEY-----") : NULL;
                sb_str(&b, "[REDACTED PRIVATE KEY]");
                redactions++;
                if (!tail) break;
                p = tail + 16;
                continue;
            }
        }
        int bow = p == in || !is_tokc(p[-1]);    /* beginning of word */
        size_t k;
        if (bow && (k = known_key(p))) { sb_str(&b, "[REDACTED]"); redactions++; p += k; continue; }
        if (bow && next_secret && *p != ' ' && *p != '\t' && *p != '-') {   /* --password value */
            size_t L = strcspn(p, " \t\n\"'");
            sb_str(&b, "[REDACTED]");
            redactions++;
            p += L;
            next_secret = 0;
            continue;
        }
        /* mysql -pSECRET (password glued to the option) */
        if (bow && p[0] == '-' && p[1] == 'p' && p[2] && p[2] != ' ' && p[2] != '\t' && p[2] != '\n') {
            const char *ls = line_start;
            size_t ll = strcspn(ls, "\n");
            char tmp[512];
            snprintf(tmp, sizeof tmp, "%.*s", (int)(ll < sizeof tmp ? ll : sizeof tmp - 1), ls);
            if (strstr(tmp, "mysql") || strstr(tmp, "mariadb")) {
                sb_str(&b, "-p[REDACTED]");
                redactions++;
                p += 2 + strcspn(p + 2, " \t\n\"'");
                continue;
            }
        }
        /* scheme://user:password@host */
        if (!strncmp(p, "://", 3)) {
            const char *at = p + 3;
            size_t L = strcspn(at, " \t\n/@");
            const char *colon = memchr(at, ':', L);
            if (at[L] == '@' && colon) {
                sb_add(&b, p, (size_t)(colon - p) + 1);
                sb_str(&b, "[REDACTED]@");
                redactions++;
                p = at + L + 1;
                continue;
            }
        }
        /* name=value, name: value */
        if ((*p == '=' || (*p == ':' && (p[1] == ' ' || p[1] == '\t'))) && p > in) {
            const char *q = p;
            while (q > line_start && is_word(q[-1])) q--;
            if (secret_name(q, (size_t)(p - q))) {
                const char *v = p + 1;
                sb_add(&b, p, 1);
                while (*v == ' ' || *v == '\t') sb_add(&b, v++, 1);
                if (*v && *v != '\n') {
                    char quote = *v == '"' || *v == '\'' ? *v : 0;
                    size_t L = quote ? strcspn(v + 1, quote == '"' ? "\"\n" : "'\n") + 2 : strcspn(v, " \t\n,;&)\"'");
                    sb_str(&b, quote ? (quote == '"' ? "\"[REDACTED]\"" : "'[REDACTED]'") : "[REDACTED]");
                    redactions++;
                    p = v + L;
                    if (quote && p[-1] != quote) p--;
                    continue;
                }
                p = v;
                continue;
            }
        }
        /* separated options such as --password value / --token value */
        if (bow && p[0] == '-' && p[1] == '-') {
            size_t L = 2;
            while (is_word(p[L]) && p[L] != '.') L++;
            if ((p[L] == ' ' || p[L] == '\t') && secret_name(p + 2, L - 2)) next_secret = 1;
        } else if (*p != ' ' && *p != '\t' && bow) {
            next_secret = 0;
        }
        sb_add(&b, p++, 1);
    }
    return b.p;
}

#endif

/* lines starting with protocol markers (@@, <<<SEND>>>) get a leading space to neutralise them */
/* length of a valid UTF-8 sequence, 0 for a broken byte */
static int utf8_len(const unsigned char *p)
{
    int n = *p < 0x80 ? 1 : (*p >> 5) == 6 ? 2 : (*p >> 4) == 14 ? 3 : (*p >> 3) == 30 ? 4 : 0;
    for (int i = 1; i < n; i++)
        if ((p[i] & 0xC0) != 0x80) return 0;
    return n;
}

static char *mask_text(const char *in)
{
    struct sbuf b = { 0 };
    sb_str(&b, "");
    for (const char *p = in; *p;) {
        int u = utf8_len((const unsigned char *)p);
        if (!u) { sb_str(&b, "?"); p++; continue; }     /* truncated multi-byte text etc.: the API would return 400 */
        if (u > 1) { sb_add(&b, p, (size_t)u); p += u; continue; }
        int bol = p == in || p[-1] == '\n';
        if (bol && (!strncmp(p, "@@", 2) || !strncmp(p, "<<<SEND>>>", 10))) sb_str(&b, " ");
        size_t last, len;
        int prev_ok = p == in || !((p[-1] >= '0' && p[-1] <= '9') || p[-1] == '.');
        if (prev_ok && *p >= '0' && *p <= '9' && (len = ipv4_len(p, &last))) {
            char tok[16];
            sb_add(&b, p, last);
            snprintf(tok, sizeof tok, "***%d", mask_id(p + last, len - last));
            sb_str(&b, tok);
            p += len;
            continue;
        }
        if (!strncmp(p, "/home/", 6)) {
            const char *u = p + 6, *e = u;
            while ((*e >= 'a' && *e <= 'z') || (*e >= 'A' && *e <= 'Z') ||
                   (*e >= '0' && *e <= '9') || *e == '_' || *e == '-' || *e == '.') e++;
            if (e - u >= 2) {
                char tok[16];
                sb_add(&b, p, 7);                       /* "/home/" + first character */
                snprintf(tok, sizeof tok, "***%d", mask_id(u + 1, (size_t)(e - u - 1)));
                sb_str(&b, tok);
                p = e;
                continue;
            }
        }
        sb_add(&b, p++, 1);
    }
    return b.p;
}

static char *unmask_text(const char *in)
{
    struct sbuf b = { 0 };
    sb_str(&b, "");
    for (const char *p = in; *p;) {
        if (!strncmp(p, "***", 3) && p[3] >= '1' && p[3] <= '9') {
            char *e;
            long id = strtol(p + 3, &e, 10);
            if (id >= 1 && id <= nmask) { sb_str(&b, mask_orig[id - 1]); p = e; continue; }
        }
        sb_add(&b, p++, 1);
    }
    return b.p;
}

/* ---------- request/reply ---------- */
static char audit_path[4300];
void llm_set_audit(const char *path) { snprintf(audit_path, sizeof audit_path, "%s", path); }

static int send_request(struct msg *m, int n, int think)
{
    struct sbuf b = { 0 };
    redactions = 0;
    sb_str(&b, think ? "@@OPT think\n" : "");
    for (int i = 0; i < n; i++) {
#ifdef HAETAE_LLM_RAW                                   /* lab/ai-attacker build only: bait values are fake, and masking would distort measurements */
        char *clean = strdup(m[i].content);
#else
        char *clean = redact_text(m[i].content);       /* 1) redact secret values → 2) mask IPs and home names */
#endif
        char *masked = clean ? mask_text(clean) : NULL;
        free(clean);
        if (!masked) continue;
        if (g_trace && strcmp(masked, m[i].content))
            TRACE("mask: masked sensitive request content");
        sb_str(&b, "@@ROLE ");
        sb_str(&b, m[i].role);
        sb_str(&b, "\n");
        sb_str(&b, masked);
        sb_str(&b, "\n");
        free(masked);
    }
    sb_str(&b, "<<<SEND>>>\n");
    TRACE("write(pipe -> llm_helper, %zu bytes)", b.n);
    if (audit_path[0] && b.p) {                      /* keep what was actually sent as a file (audit) */
        TRACE("open(\"%s\", O_CREAT|O_WRONLY|O_TRUNC, 0600) ; write [audit]", audit_path);
        int fd = open(audit_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fd >= 0) { write_all(fd, b.p, b.n); close(fd); }
    }
    if (redactions) TRACE("redact: masked %d secrets", redactions);
    int rc = b.p ? write_all(to_h, b.p, b.n) : -1;
    free(b.p);
    return rc;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000;
}

/* AI wait indicator: elapsed time every 0.1 s (terminal REPL only) */
static void spin(const char *label, long start, int clear)
{
    static const char *fr[] = { "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏" };
    if (clear) { fputs("\r\033[K", stderr); return; }
    long el = now_ms() - start;
    fprintf(stderr, T("\r%s%s %s… %ld.%lds%s  (Ctrl+C to cancel)", "\r%s%s %s… %ld.%lds%s  (Ctrl+C 취소)"), g_color ? "\033[36m" : "", fr[(el / 100) % 10],
            label, el / 1000, (el % 1000) / 100, g_color ? "\033[0m" : "");
    fflush(stderr);
}

/* read up to <<<END>>>. poll watches stdin (terminal) and the helper pipe together. 1 = helper died */
static int read_reply(struct sbuf *b, const char *label, int timeout, char *err, size_t errsz)
{
    struct pollfd fds[2] = { { from_h, POLLIN, 0 }, { STDIN_FILENO, POLLIN, 0 } };
    int nf = g_interactive ? 2 : 1, rc = 0;
    int show = label && g_interactive && isatty(STDERR_FILENO) && !g_trace;
    long start = now_ms();
    g_alarm = 0;
    TRACE("alarm(%d) ; poll(llm pipe%s)", timeout, nf == 2 ? " + stdin" : "");
    alarm((unsigned)timeout);
    sb_str(b, "");
    while (!b->p || !strstr(b->p, "<<<END>>>\n")) {
        int pr = poll(fds, nf, show ? 100 : -1);
        if (pr < 0) {
            if (errno != EINTR) { snprintf(err, errsz, "poll: %s", strerror(errno)); rc = -1; break; }
            if (g_cancel) { rc = -2; break; }
            if (g_alarm) { snprintf(err, errsz, "timeout (%ds)", timeout); rc = -1; break; }
            continue;
        }
        if (show) spin(label, start, 0);
        if (pr == 0) continue;
        if (nf == 2 && (fds[1].revents & POLLIN)) {
            char c;                      /* input during analysis is discarded (Ctrl+C arrives as SIGINT) */
            if (read(STDIN_FILENO, &c, 1) <= 0) nf = 1;
        }
        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            char tmp[4096];
            ssize_t k = read(from_h, tmp, sizeof tmp);
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) { snprintf(err, errsz, "llm_helper died"); rc = 1; break; }
            sb_add(b, tmp, (size_t)k);
        }
    }
    if (show) spin(label, start, 1);
    alarm(0);
    return rc;
}

void llm_reply_free(struct llm_reply *r)
{
    free(r->text);
    free(r->think);
    memset(r, 0, sizeof *r);
}

/* reply: "@@USAGE in out\n" ["@@THINK <JSON string>\n"] body */
int llm_request(struct msg *m, int n, int think, const char *label, struct llm_reply *r, char *err, size_t errsz)
{
    memset(r, 0, sizeof *r);
    for (int attempt = 0; attempt < 2; attempt++) {
        if (hpid > 0 && waitpid(hpid, NULL, WNOHANG) == hpid) {   /* restart the helper if it died */
            close(to_h); close(from_h);
            hpid = -1;
        }
        if (hpid < 0 && llm_start() < 0) {
            snprintf(err, errsz, "cannot start llm_helper: %s", strerror(errno));
            return -1;
        }
        struct sbuf b = { 0 };
        long start = now_ms();
        int rc = send_request(m, n, think) < 0 ? 1 : read_reply(&b, label, g_llm_timeout ? g_llm_timeout : think ? LLM_TIMEOUT_THINK : LLM_TIMEOUT, err, errsz);
        if (rc == 1) { snprintf(err, errsz, "llm_helper died"); free(b.p); llm_stop(); continue; }
        if (rc < 0) { free(b.p); llm_stop(); return rc; }   /* restart the helper so replies stay in sync */

        *strstr(b.p, "<<<END>>>\n") = '\0';
        if (!strncmp(b.p, "@@ERROR ", 8)) {
            char *nl = strchr(b.p, '\n');
            if (nl) *nl = '\0';
            snprintf(err, errsz, "%s", b.p + 8);
            free(b.p);
            return -1;
        }
        char *body = strchr(b.p, '\n');
        if (strncmp(b.p, "@@USAGE ", 8) || !body || sscanf(b.p + 8, "%ld %ld", &r->in, &r->out) != 2) {
            snprintf(err, errsz, "bad reply from llm_helper");
            free(b.p);
            return -1;
        }
        body++;
        if (!strncmp(body, "@@THINK ", 8)) {
            char *nl = strchr(body, '\n');
            if (nl) *nl = '\0';
            json_object *j = json_tokener_parse(body + 8);
            if (j && json_object_is_type(j, json_type_string)) r->think = unmask_text(json_object_get_string(j));
            json_object_put(j);
            body = nl ? nl + 1 : body + strlen(body);
        }
        g_in_tok += r->in;
        g_out_tok += r->out;
        r->ms = now_ms() - start;
        r->redacted = redactions;
        r->text = unmask_text(body);
        free(b.p);
        return r->text ? 0 : -1;
    }
    return -1;
}
