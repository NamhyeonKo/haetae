/* shell.c — parser and executor of the fake shell. Tokenise (variables stay as \001name\002 placeholders, expanded at run time) →
 * run lists, &&/||, { }, if, for → pipelines go to mimicked commands (builtins.c, risky.c), unknown commands to the LLM (ai.c).
 * One command (pipeline) = one cmd event. There is no path that execs attacker input. */
#include "trapsh.h"

#include <glob.h>
#include <json-c/json.h>
#include <string.h>
#include <unistd.h>

static int last_status;
static int force_nollm;                /* 1 = this attempt runs without the LLM (retry with mimicked commands after an LLM failure) */

int can_llm(void) { return !S.no_llm && !force_nollm && S.nllm < 40; }

/* ---------- shell variables ---------- */
static struct { char name[32], val[512]; } V[32];   /* assignment and for-loop variables */
static int nv;

static void set_var(const char *name, const char *val)
{
    int i = 0;
    while (i < nv && strcmp(V[i].name, name)) i++;
    if (i == nv) { if (nv == 32) return; nv++; }
    snprintf(V[i].name, sizeof V[i].name, "%s", name);
    snprintf(V[i].val, sizeof V[i].val, "%s", val);
}

const char *var_value(const char *name, char *buf, size_t n)
{
    for (int i = 0; i < nv; i++) if (!strcmp(V[i].name, name)) return V[i].val;
    if (!strcmp(name, "HOME")) return prof("home");
    if (!strcmp(name, "USER") || !strcmp(name, "LOGNAME")) return prof("user");
    if (!strcmp(name, "SHELL")) return "/bin/bash";
    if (!strcmp(name, "0")) return "-bash";
    if (!strcmp(name, "$")) return prof("bash_pid");
    if (!strcmp(name, "PWD")) return S.cwd;
    if (!strcmp(name, "HOSTNAME")) return prof("hostname");
    if (!strcmp(name, "PATH")) return "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin";
    if (!strcmp(name, "TERM")) return getenv("TERM") ? getenv("TERM") : "xterm-256color";
    if (!strcmp(name, "?")) { snprintf(buf, n, "%d", last_status); return buf; }
    return "";
}

/* ---------- tokens ---------- */
enum { W, SEMI, AND, OR, PIPE, OUT, APP, IN, ERRTO, ERR2OUT, ALLTO };
struct tok { int t, q, at, end; char s[1024]; };

static void wadd(struct tok *k, size_t *L, const char *s, size_t n)
{
    while (n-- && *L + 1 < sizeof k->s) k->s[(*L)++] = *s++;
    k->s[*L] = '\0';
}

/* complex syntax ( $( ) ` ( ) << ) sets *complex=1. $VAR stays a \001name\002 placeholder, expanded at run time */
static int tokenize(const char *line, struct tok *tk, int max, int *complex)
{
    int n = 0;
    const char *p = line;
    *complex = 0;
    while (*p && n < max) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        struct tok *k = &tk[n];
        memset(k, 0, sizeof *k);
        k->at = (int)(p - line);
        int t = -1, adv = 0;
        if (!strncmp(p, "&&", 2)) t = AND, adv = 2;
        else if (!strncmp(p, "||", 2)) t = OR, adv = 2;
        else if (!strncmp(p, "2>&1", 4)) t = ERR2OUT, adv = 4;
        else if (!strncmp(p, "2>>", 3)) t = ERRTO, adv = 3;
        else if (!strncmp(p, "2>", 2)) t = ERRTO, adv = 2;
        else if (!strncmp(p, "&>", 2) || !strncmp(p, ">&", 2)) t = ALLTO, adv = 2;
        else if (!strncmp(p, ">>", 2)) t = APP, adv = 2;
        else if (!strncmp(p, "1>", 2)) t = OUT, adv = 2;
        else if (!strncmp(p, "<<", 2)) { *complex = 1; t = IN, adv = 2; }
        else if (*p == ';' || *p == '&') t = SEMI, adv = 1;
        else if (*p == '|') t = PIPE, adv = 1;
        else if (*p == '>') t = OUT, adv = 1;
        else if (*p == '<') t = IN, adv = 1;
        else if (strchr("()`", *p)) { *complex = 1; t = SEMI; adv = 1; }
        if (t >= 0) { k->t = t; p += adv; k->end = (int)(p - line); n++; continue; }
        size_t L = 0;
        k->t = W;
        while (*p && !strchr(" \t;&|<>", *p)) {
            if (*p == '\'') {
                const char *e = strchr(p + 1, '\'');
                if (!e) e = p + strlen(p);
                wadd(k, &L, p + 1, (size_t)(e - p - 1));
                k->q = 1;
                p = *e ? e + 1 : e;
            } else if (*p == '"') {
                k->q = 1;
                for (p++; *p && *p != '"'; p++) {
                    if (*p == '\\' && p[1] && strchr("$`\"\\", p[1])) { wadd(k, &L, ++p, 1); continue; }   /* bash: only these four escape inside double quotes */
                    if (*p == '`' || (*p == '$' && p[1] == '(')) *complex = 1;
                    if (*p == '$' && p[1] && p[1] != ' ') {
                        char nm[64], vb[32];
                        size_t m = 0;
                        int br = p[1] == '{';
                        const char *s = p + 1 + br;
                        if (*s == '$' || *s == '?' || *s == '0') nm[m++] = *s++;
                        else while (m < 63 && (*s == '_' || (*s >= 'A' && *s <= 'Z') || (*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9'))) nm[m++] = *s++;
                        nm[m] = '\0';
                        if (br && *s == '}') s++;
                        (void)vb;
                        wadd(k, &L, "\001", 1);          /* expanded at run time (for-loop variables) */
                        wadd(k, &L, nm, m);
                        wadd(k, &L, "\002", 1);
                        p = s - 1;
                        continue;
                    }
                    wadd(k, &L, p, 1);
                }
                if (*p) p++;
            } else if (*p == '\\' && p[1]) {
                wadd(k, &L, p + 1, 1);
                p += 2;
            } else if (*p == '$' && (p[1] == '(' )) {
                *complex = 1;
                wadd(k, &L, p++, 1);
            } else if (*p == '$' && p[1] && !strchr(" \t;&|<>", p[1])) {
                char nm[64], vb[32];
                size_t m = 0;
                int br = p[1] == '{';
                const char *s = p + 1 + br;
                if (*s == '$' || *s == '?' || *s == '0') nm[m++] = *s++;
                else while (m < 63 && (*s == '_' || (*s >= 'A' && *s <= 'Z') || (*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9'))) nm[m++] = *s++;
                nm[m] = '\0';
                if (br && *s == '}') s++;
                (void)vb;
                wadd(k, &L, "\001", 1);
                wadd(k, &L, nm, m);
                wadd(k, &L, "\002", 1);
                p = s;
            } else {
                if (strchr("()`", *p)) *complex = 1;
                wadd(k, &L, p++, 1);
            }
        }
        k->end = (int)(p - line);
        n++;
    }
    return n;
}

/* ---------- stages (one pipe segment) ---------- */
struct stage {
    char *av[MAXA];
    int ac, app, droperr, err2out;
    char out[1024], inf[1024];
};

static void expand(const char *in, char *out, size_t n)
{
    size_t L = 0;
    for (const char *p = in; *p && L + 1 < n; p++) {
        if (*p != '\001') { out[L++] = *p; continue; }
        const char *e = strchr(p, '\002');
        char nm[64], vb[32];
        snprintf(nm, sizeof nm, "%.*s", e ? (int)(e - p - 1) : 0, p + 1);
        L += (size_t)snprintf(out + L, n - L, "%s", var_value(nm, vb, sizeof vb));
        if (L >= n) L = n - 1;
        if (!e) break;
        p = e;
    }
    out[L] = '\0';
}

/* unquoted * ? [ glob against the decoy folder */
static void add_word(struct stage *st, struct tok *k0)
{
    if (st->ac >= MAXA - 1) return;
    struct tok kk = *k0, *k = &kk;
    expand(k0->s, k->s, sizeof k->s);
    if (!k->q && k->s[0] == '~' && (k->s[1] == '\0' || k->s[1] == '/')) {   /* ~ → home */
        char t[1024];
        snprintf(t, sizeof t, "%s%s", prof("home"), k->s + 1);
        snprintf(k->s, sizeof k->s, "%s", t);
    }
    if (!k->q && strpbrk(k->s, "*?[")) {
        char fk[1100], pat[PATH_MAX], rootcwd[PATH_MAX];
        glob_t g;
        fake_norm(k->s, fk, sizeof fk);
        real_of(fk, pat, sizeof pat);
        size_t rl = strlen(S.root), cl;
        snprintf(rootcwd, sizeof rootcwd, "%s%s/", S.root, strcmp(S.cwd, "/") ? S.cwd : "");
        cl = strlen(rootcwd);
        if (glob(pat, 0, NULL, &g) == 0) {
            for (size_t i = 0; i < g.gl_pathc && st->ac < MAXA - 1; i++) {
                const char *m = g.gl_pathv[i];
                st->av[st->ac++] = strdup(k->s[0] == '/' || k->s[0] == '~' ? m + rl : !strncmp(m, rootcwd, cl) ? m + cl : m + rl);
            }
            globfree(&g);
            return;
        }
    }
    st->av[st->ac++] = strdup(k->s);
}

static void stage_free(struct stage *st)
{
    for (int i = 0; i < st->ac; i++) free(st->av[i]);
    st->ac = 0;
}


/* ---------- execution ---------- */
void ev_cmd(const char *text, const char *cwd0, long t0, int status)
{
    json_object *o = ev_new("cmd");
    char ex[1001];
    snprintf(ex, sizeof ex, "%.*s", (int)(O.n + E.n < 1000 ? O.n : 1000), O.p ? O.p : "");
    if (O.n < 1000 && E.p) { size_t L = strlen(ex); snprintf(ex + L, sizeof ex - L, "%s", E.p); }
    json_object_object_add(o, "cwd", json_object_new_string(cwd0));
    json_object_object_add(o, "cmd", json_object_new_string_len(text, (int)strnlen(text, 1000)));
    json_object_object_add(o, "engine", json_object_new_string(CI.engine));
    json_object_object_add(o, "status", json_object_new_int(status));
    json_object_object_add(o, "latency_ms", json_object_new_int64(now_ms() - t0));
    json_object_object_add(o, "out_bytes", json_object_new_int64((int64_t)(O.n + E.n)));
    json_object_object_add(o, "out", json_object_new_string(ex));
    json_object_object_add(o, "intent", S.intent[0] ? json_object_new_string(S.intent) : NULL);
    json_object_object_add(o, "bait", CI.bait[0] ? json_object_new_string(CI.bait) : NULL);
    json_object_object_add(o, "risk", CI.risk ? json_object_new_string(CI.risk) : NULL);
    json_object_object_add(o, "ai", json_object_new_int(ai_signals()));
    if (S.cur_gap >= 0) json_object_object_add(o, "gap_ms", json_object_new_int64(S.cur_gap));
    if (S.cur_tarpit > 0) json_object_object_add(o, "tarpit_ms", json_object_new_int64(S.cur_tarpit));
    S.cur_tarpit = 0;
    S.cur_gap = -1;                                         /* first command of a line only (gaps inside a chain excluded) */
    const char *s = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN);
    if (strlen(s) >= TRAP_MSG_MAX - 16) {                   /* shrink the output excerpt to fit a queue message */
        ex[200] = '\0';
        json_object_object_add(o, "out", json_object_new_string(ex));
    }
    ev_send(o, TRAP_EVENT);
}

void flush_out(void)
{
    if (O.n) fwrite(O.p, 1, O.n, stdout);
    fflush(stdout);
    if (E.n) fwrite(E.p, 1, E.n, S.tty ? stdout : stderr);
    fflush(S.tty ? stdout : stderr);
}

/* one pipeline = one event. All mimicked commands are joined in C; if any is unknown, the whole pipeline goes to the LLM */
static int run_pipeline(struct stage *st, int ns, const char *text)
{
    char cwd0[1024];
    long t0 = now_ms();
    int status = 0, quit = 0;
    snprintf(cwd0, sizeof cwd0, "%s", S.cwd);
    memset(&CI, 0, sizeof CI);
    const char *risk = suspicious_cmd(text);
    int known = 1;
    for (int i = 0; i < ns; i++) known &= st[i].ac > 0 && find_builtin(st[i].av[0]) != NULL;
    for (int attempt = 0; attempt < 2; attempt++) {
        force_nollm = attempt;
        O.n = E.n = 0;
        if (O.p) O.p[0] = '\0';
        if (E.p) E.p[0] = '\0';
        CI.engine = "builtin";
        int llm = !known;
        for (int i = 0; i < ns && !llm; i++) {
            struct obuf in = O;
            O = (struct obuf){ 0 };
            if (i == 0) { free(in.p); in = (struct obuf){ 0 }; }
            if (st[i].inf[0]) {
                char f[1100];
                fake_norm(st[i].inf, f, sizeof f);
                free(in.p);
                in.p = f_read(f, &in.n);
                if (!in.p) { errf("-bash: %s: No such file or directory\n", st[i].inf); free(in.p); status = 1; break; }
            }
            size_t e0 = E.n;
            status = find_builtin(st[i].av[0])(st[i].ac, st[i].av, in.p, in.n);
            free(in.p);
            if (status == BI_LLM) { llm = 1; break; }
            if (status == BI_EXIT) { quit = 1; status = 0; }
            if (st[i].err2out && E.n > e0) { out_add(E.p + e0, E.n - e0); E.n = e0; E.p[e0] = '\0'; }
            if (st[i].droperr) { E.n = e0; if (E.p) E.p[e0] = '\0'; }
            if (st[i].out[0]) {                                 /* > file: really written if the location is writable */
                char f[1100];
                fake_norm(st[i].out, f, sizeof f);
                if (!strcmp(f, "/dev/null")) {}
                else if (!writable(f) || denied(f)) errf("-bash: %s: Permission denied\n", st[i].out);
                else f_write(f, O.p ? O.p : "", O.n, st[i].app);
                O.n = 0;
                if (O.p) O.p[0] = '\0';
            }
        }
        if (!llm) break;
        O.n = E.n = 0;
        char eng[16] = "llm";
        if (can_llm() && llm_output(text, eng) == 0) { CI.engine = !strcmp(eng, "cache") ? "cache" : "llm"; status = 0; break; }
        if (known) continue;                                    /* mimicked commands retry without the LLM */
        CI.engine = "fallback";
        errf("-bash: %s: command not found\n", ns && st[0].ac ? st[0].av[0] : text);
        status = 127;
        break;
    }
    force_nollm = 0;
    if (!CI.risk && risk) CI.risk = risk;
    flush_out();
    ev_cmd(text, cwd0, t0, status);
    S.ncmd++;
    last_status = status;
    return quit ? -1 : status;
}

/* reverse shells and fork bombs: mimicked only (no real connection or fork) */
/* ---------- executor: lists, &&/||, { }, if, for (while, case, $( ) go to the LLM) ---------- */
static struct tok tk[256];
static const char *cur_line;
static int quit_req, loop_depth;

static int is_word(int i, int a, const char *w)
{
    if (tk[i].t != W || tk[i].q || strcmp(tk[i].s, w)) return 0;
    if (i == a) return 1;
    const struct tok *p = &tk[i - 1];
    if (p->t == SEMI || p->t == AND || p->t == OR || p->t == PIPE) return 1;
    static const char *lead[] = { "then", "do", "else", "elif", "{", "!", "if", "while", "until", NULL };
    for (int k = 0; lead[k]; k++) if (p->t == W && !p->q && !strcmp(p->s, lead[k])) return 1;
    return 0;
}

static int opener(int i, int a)
{
    return is_word(i, a, "{") || is_word(i, a, "if") || is_word(i, a, "for") || is_word(i, a, "while") ||
           is_word(i, a, "until") || is_word(i, a, "case");
}
static int closer(int i, int a) { return is_word(i, a, "}") || is_word(i, a, "fi") || is_word(i, a, "done") || is_word(i, a, "esac"); }

/* position of keyword w at depth 0 in [from, b), or -1 */
static int scan(int from, int b, int a, const char *w)
{
    int d = 0;
    for (int i = from; i < b; i++) {
        if (!d && is_word(i, a, w)) return i;
        if (opener(i, a)) d++;
        else if (closer(i, a)) d--;
    }
    return -1;
}

/* a line fragment with unsupported syntax goes to the LLM whole */
static void run_by_llm(const char *text)
{
    memset(&CI, 0, sizeof CI);
    O.n = E.n = 0;
    long t0 = now_ms();
    char eng[16] = "llm";
    int status = 0;
    if (can_llm() && llm_output(text, eng) == 0) CI.engine = !strcmp(eng, "cache") ? "cache" : "llm";
    else { CI.engine = "fallback"; errf("-bash: syntax error near unexpected token `%s'\n", strpbrk(text, "(`") ? "(" : "newline"); status = 2; }
    CI.risk = suspicious_cmd(text);
    if (strstr(text, "crontab")) CI.risk = "persist";
    flush_out();
    ev_cmd(text, S.cwd, t0, status);
    S.ncmd++;
    last_status = status;
}

static int is_assign(const char *s)
{
    const char *eq = strchr(s, '=');
    if (!eq || eq == s || !((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || *s == '_')) return 0;
    for (const char *p = s; p < eq; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '_')) return 0;
    return 1;
}

static void exec_list(int a, int b, int base);

/* simple pipeline [a, b) */
static void exec_pipeline(int a, int b)
{
    struct stage st[16];
    int ns = 1;
    memset(st, 0, sizeof st);
    for (int i = a; i < b; i++) {
        struct tok *k = &tk[i];
        struct stage *c = &st[ns - 1];
        if (k->t == W) add_word(c, k);
        else if (k->t == PIPE && ns < 16) ns++;
        else if (k->t == ERR2OUT) c->err2out = 1;
        else if (i + 1 < b && tk[i + 1].t == W && (k->t == OUT || k->t == APP || k->t == IN || k->t == ERRTO || k->t == ALLTO)) {
            char f[1024];
            expand(tk[++i].s, f, sizeof f);
            if (k->t == OUT || k->t == APP || k->t == ALLTO) { snprintf(c->out, sizeof c->out, "%s", f); c->app = k->t == APP; }
            if (k->t == ALLTO) c->err2out = 1;
            if (k->t == IN) snprintf(c->inf, sizeof c->inf, "%s", f);
            if (k->t == ERRTO) c->droperr = !strcmp(f, "/dev/null"), c->err2out = 0;
        }
    }
    if (ns == 1 && st[0].ac == 1 && is_assign(st[0].av[0])) {   /* X=value */
        char *eq = strchr(st[0].av[0], '=');
        *eq = '\0';
        set_var(st[0].av[0], eq + 1);
        last_status = 0;
    } else if (st[0].ac) {
        char text[2048];
        if (loop_depth) {                                       /* inside a loop: record the expanded command actually run */
            size_t L = 0;
            text[0] = '\0';
            for (int k = 0; k < ns; k++)
                for (int x = 0; x < st[k].ac && L + 2 < sizeof text; x++)
                    L += (size_t)snprintf(text + L, sizeof text - L, "%s%s%s", k && !x ? " | " : "", L && x ? " " : "", st[k].av[x]);
        } else {
            snprintf(text, sizeof text, "%.*s", tk[b - 1].end - tk[a].at, cur_line + tk[a].at);
        }
        if (run_pipeline(st, ns, text) == -1) quit_req = 1;
    }
    for (int k = 0; k < ns; k++) stage_free(&st[k]);
}

/* one command: { }, if, for, !, otherwise a pipeline */
static void exec_elem(int a, int b, int base)
{
    if (is_word(a, base, "!")) { exec_elem(a + 1, b, base); last_status = !last_status; return; }
    if (is_word(a, base, "{")) {
        int c = scan(a + 1, b, base, "}");
        if (c < 0) { run_by_llm(cur_line); return; }
        exec_list(a + 1, c, a + 1);
        return;
    }
    if (is_word(a, base, "if")) {
        int c = a;
        last_status = 0;
        for (;;) {
            int th = scan(c + 1, b, base, "then");
            if (th < 0) { run_by_llm(cur_line); return; }
            int nx = b, e1 = scan(th + 1, b, base, "elif"), e2 = scan(th + 1, b, base, "else"), fi = scan(th + 1, b, base, "fi");
            if (fi < 0) { run_by_llm(cur_line); return; }
            nx = fi;
            if (e2 >= 0 && e2 < nx) nx = e2;
            if (e1 >= 0 && e1 < nx) nx = e1;
            exec_list(c + 1, th, c + 1);
            if (!last_status) { exec_list(th + 1, nx, th + 1); return; }
            if (nx == e1) { c = e1; continue; }
            if (nx == e2) exec_list(e2 + 1, fi, e2 + 1);
            else last_status = 0;
            return;
        }
    }
    if (is_word(a, base, "for")) {
        int sm = a + 3;
        while (sm < b && tk[sm].t != SEMI) sm++;
        int dd = sm < b ? scan(sm, b, base, "do") : -1, dn = dd >= 0 ? scan(dd + 1, b, base, "done") : -1;
        if (a + 2 >= b || tk[a + 1].t != W || strcmp(tk[a + 2].s, "in") || dd < 0 || dn < 0) { run_by_llm(cur_line); return; }
        struct stage words = { 0 };
        for (int i = a + 3; i < sm; i++) if (tk[i].t == W) add_word(&words, &tk[i]);
        loop_depth++;
        last_status = 0;
        for (int w = 0; w < words.ac && w < 50 && !quit_req; w++) {   /* at most 50 iterations */
            set_var(tk[a + 1].s, words.av[w]);
            exec_list(dd + 1, dn, dd + 1);
        }
        loop_depth--;
        stage_free(&words);
        return;
    }
    if (is_word(a, base, "while") || is_word(a, base, "until") || is_word(a, base, "case")) {
        char text[2048];
        snprintf(text, sizeof text, "%.*s", tk[b - 1].end - tk[a].at, cur_line + tk[a].at);
        run_by_llm(text);
        return;
    }
    exec_pipeline(a, b);
}

/* list [a, b): items separated by ; with && || inside an item */
static void exec_list(int a, int b, int base)
{
    int i = a, prev = SEMI;
    (void)base;
    while (i < b && !quit_req) {
        if (tk[i].t == SEMI) { i++; prev = SEMI; continue; }
        int j = i, d = 0;
        for (; j < b; j++) {
            if (opener(j, i)) d++;
            else if (closer(j, i)) d--;
            else if (!d && (tk[j].t == SEMI || tk[j].t == AND || tk[j].t == OR)) break;
        }
        int skip = (prev == AND && last_status != 0) || (prev == OR && last_status == 0);
        if (!skip) exec_elem(i, j, i);
        if (j >= b) break;
        prev = tk[j].t;
        i = j + 1;
    }
}

/* 1 = exit requested */
int run_line(const char *line)
{
    int complex, nt = tokenize(line, tk, 256, &complex);
    if (special(line)) return 0;
    if (complex) { run_by_llm(line); return 0; }             /* $(…), `…`, subshells */
    cur_line = line;
    quit_req = 0;
    exec_list(0, nt, 0);
    return quit_req;
}

