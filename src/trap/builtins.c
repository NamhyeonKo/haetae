/* builtins.c — mimicked commands (side-effect free). Reads the decoy folder with real system calls to answer like a real server.
 * ls, cat, grep, find, ps, id … and the command table. System paths missing from the decoy folder return BI_LLM and go to the LLM. */
#include "trapsh.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <regex.h>
#include <string.h>
#include <unistd.h>

/* ---------- mimicked commands ---------- */

static void mode_str(mode_t m, char *s)
{
    s[0] = S_ISDIR(m) ? 'd' : S_ISLNK(m) ? 'l' : '-';
    const char *x = "rwxrwxrwx";
    for (int i = 0; i < 9; i++) s[i + 1] = (m & (0400 >> i)) ? x[i] : '-';
    if (m & S_ISVTX) s[9] = (m & 01) ? 't' : 'T';
    s[10] = '\0';
}

static void human(off_t sz, char *b, size_t n)
{
    if (sz < 1024) snprintf(b, n, "%ld", (long)sz);
    else if (sz < 1024 * 1024) snprintf(b, n, "%.1fK", sz / 1024.0);
    else snprintf(b, n, "%.1fM", sz / 1048576.0);
}

static void long_line(const char *fake, const char *name, const struct stat *st, int h)
{
    char m[12], d[32], sz[24];
    struct tm tm;
    mode_str(st->st_mode, m);
    localtime_r(&st->st_mtime, &tm);
    strftime(d, sizeof d, time(NULL) - st->st_mtime > 180 * 86400 ? "%b %e  %Y" : "%b %e %H:%M", &tm);
    off_t size = S_ISDIR(st->st_mode) ? 4096 : st->st_size;
    if (h) human(size, sz, sizeof sz);
    else snprintf(sz, sizeof sz, "%ld", (long)size);
    const char *o = owner_of(fake);
    outf("%s %ld %s %s %5s %s %s\n", m, (long)st->st_nlink, o, o, sz, d, name);
}

static int cmp_str(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static int b_ls(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    int l = 0, a = 0, A = 0, h = 0, one = 0, rc = 0, nt = 0;
    char *targets[MAXA];
    for (int i = 1; i < ac; i++) {
        if (av[i][0] == '-' && av[i][1]) {
            for (char *c = av[i] + 1; *c; c++) l |= *c == 'l', a |= *c == 'a', A |= *c == 'A', h |= *c == 'h', one |= *c == '1';
        } else targets[nt++] = av[i];
    }
    if (!nt) targets[nt++] = ".";
    for (int t = 0; t < nt; t++) {
        char f[1100];
        struct stat st;
        fake_norm(targets[t], f, sizeof f);
        if (!strncmp(f, "/proc/self/exe", 14) || (!strncmp(f, "/proc/", 6) && strstr(f, "/exe") && strstr(f, prof("bash_pid")))) {
            outf("lrwxrwxrwx 1 %s %s 0 %s %s -> /usr/bin/bash\n", prof("user"), prof("user"), "Dec  3 09:12", targets[t]);
            continue;
        }
        if (denied(f)) { errf("ls: cannot open directory '%s': Permission denied\n", targets[t]); rc = 2; continue; }
        if (f_lstat(f, &st) < 0) {
            if (nt == 1 && system_area(f) && can_llm()) return BI_LLM;
            errf("ls: cannot access '%s': No such file or directory\n", targets[t]);
            rc = 2;
            continue;
        }
        if (!S_ISDIR(st.st_mode)) {
            if (l) long_line(f, targets[t], &st, h);
            else outf("%s\n", targets[t]);
            continue;
        }
        if (system_area(f) && can_llm()) return BI_LLM;
        char r[PATH_MAX];
        real_of(f, r, sizeof r);
        TRACE("opendir(\"%s\") ; readdir", r);
        DIR *d = opendir(r);
        if (!d) continue;
        char *names[1024];
        int nn = 0;
        struct dirent *e;
        while ((e = readdir(d)) && nn < 1024) {
            if (e->d_name[0] == '.' && !a && !(A && strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))) continue;
            names[nn++] = strdup(e->d_name);
        }
        closedir(d);
        qsort(names, (size_t)nn, sizeof *names, cmp_str);
        if (nt > 1) outf("%s%s:\n", t ? "\n" : "", targets[t]);
        if (l) {
            long blocks = 0;
            for (int i = 0; i < nn; i++) blocks += 4;
            outf("total %ld\n", blocks);
        }
        for (int i = 0; i < nn; i++) {
            if (l) {
                char raw[1400], cf[1400];
                struct stat cs;
                snprintf(raw, sizeof raw, "%s/%s", f, names[i]);
                fake_norm(raw, cf, sizeof cf);                 /* resolve . and .. too (for owner display) */
                if (f_lstat(cf, &cs) == 0) long_line(cf, names[i], &cs, h);
            } else {
                outf("%s%s", names[i], one ? "\n" : i + 1 < nn ? "  " : "\n");
            }
            free(names[i]);
        }
    }
    return rc;
}

static int b_cd(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    static char prev[1024];
    char f[1100];
    struct stat st;
    const char *t = ac > 1 ? av[1] : "~";
    if (!strcmp(t, "-")) { t = prev[0] ? prev : S.cwd; outf("%s\n", t); }
    fake_norm(t, f, sizeof f);
    if (denied(f)) { errf("-bash: cd: %s: Permission denied\n", t); return 1; }
    if (f_lstat(f, &st) < 0) { errf("-bash: cd: %s: No such file or directory\n", t); return 1; }
    if (!S_ISDIR(st.st_mode)) { errf("-bash: cd: %s: Not a directory\n", t); return 1; }
    snprintf(prev, sizeof prev, "%s", S.cwd);
    snprintf(S.cwd, sizeof S.cwd, "%s", f);
    return 0;
}

static int b_pwd(int ac, char **av, const char *in, size_t inl) { (void)ac; (void)av; (void)in; (void)inl; outf("%s\n", S.cwd); return 0; }

/* pass each file argument, or stdin, to fn in turn */
static int each_input(int ac, char **av, int first, const char *in, size_t inl, const char *name,
                      void (*fn)(const char *label, const char *data, size_t n, void *ctx), void *ctx)
{
    int rc = 0, any = 0;
    for (int i = first; i < ac; i++) {
        if (av[i][0] == '-' && av[i][1]) continue;
        any = 1;
        char f[1100];
        fake_norm(av[i], f, sizeof f);
        if (denied(f)) { errf("%s: %s: Permission denied\n", name, av[i]); rc = 1; continue; }
        struct stat st;
        if (f_lstat(f, &st) < 0) {   /* the LLM invents content only when asked for a single system file (never mixed with real bait) */
            if (ac - first == 1 && (system_area(f) || under(f, "/etc")) && can_llm()) return BI_LLM;
            errf("%s: %s: No such file or directory\n", name, av[i]);
            rc = 1;
            continue;
        }
        if (S_ISDIR(st.st_mode)) { errf("%s: %s: Is a directory\n", name, av[i]); rc = 1; continue; }
        size_t n;
        char *b = f_read(f, &n);
        if (b) { fn(av[i], b, n, ctx); free(b); }
    }
    if (!any) fn("(standard input)", in ? in : "", inl, ctx);
    return rc;
}

static void cat_fn(const char *l, const char *d, size_t n, void *c) { (void)l; (void)c; out_add(d, n); }
static int b_cat(int ac, char **av, const char *in, size_t inl) { return each_input(ac, av, 1, in, inl, "cat", cat_fn, NULL); }

struct ht { long n; int tail; };
static void ht_fn(const char *l, const char *d, size_t len, void *c)
{
    (void)l;
    struct ht *h = c;
    long lines = 0;
    for (size_t i = 0; i < len; i++) lines += d[i] == '\n';
    long skip = h->tail ? lines - h->n : 0, k = 0;
    size_t start = 0;
    for (size_t i = 0; i < len; i++) {
        if (d[i] != '\n') continue;
        if (k >= skip && (h->tail || k < h->n)) out_add(d + start, i - start + 1);
        k++;
        start = i + 1;
    }
    if (start < len && (h->tail || k < h->n)) { out_add(d + start, len - start); }
}
static int b_headtail(int ac, char **av, const char *in, size_t inl)
{
    struct ht h = { 10, av[0][0] == 't' };
    char *fa[MAXA] = { av[0] };
    int nf = 1;
    for (int i = 1; i < ac; i++) {
        if (!strcmp(av[i], "-n") && i + 1 < ac) h.n = atol(av[++i]);
        else if (av[i][0] == '-' && av[i][1] >= '0' && av[i][1] <= '9') h.n = atol(av[i] + 1);
        else if (av[i][0] != '-') fa[nf++] = av[i];
    }
    return each_input(nf, fa, 1, in, inl, av[0], ht_fn, &h);
}

/* grep: libc regex (BRE by default, -E ERE, -F fixed strings). -i -v -n -c -l -h -o -w -r -s -I -e */
struct gr { const char *pat; int i, v, n, c, l, h, H, o, F, multi; long cnt; regex_t re; };

static int gr_match(struct gr *g, const char *line, regmatch_t *m)
{
    if (g->F) {
        const char *p = g->i ? strcasestr(line, g->pat) : strstr(line, g->pat);
        if (p && m) { m->rm_so = p - line; m->rm_eo = m->rm_so + (regoff_t)strlen(g->pat); }
        return p != NULL;
    }
    return regexec(&g->re, line, m ? 1 : 0, m, 0) == 0;
}

static void grep_fn(const char *label, const char *d, size_t len, void *c)
{
    struct gr *g = c;
    long ln = 0, here = 0;
    size_t start = 0;
    int pre = (g->multi || g->H) && !g->h;
    for (size_t i = 0; i <= len; i++) {
        if (i < len && d[i] != '\n') continue;
        if (i == len && start == len) break;
        ln++;
        char line[4096];
        regmatch_t m;
        snprintf(line, sizeof line, "%.*s", (int)(i - start), d + start);
        start = i + 1;
        if (gr_match(g, line, g->o ? &m : NULL) == g->v) continue;
        g->cnt++;
        here++;
        if (g->l) { outf("%s\n", label); return; }      /* -l: file name once */
        if (g->c) continue;
        if (pre) outf("%s:", label);
        if (g->n) outf("%ld:", ln);
        if (g->o && !g->v) outf("%.*s\n", (int)(m.rm_eo - m.rm_so), line + m.rm_so);
        else outf("%s\n", line);
    }
    if (g->c && g->multi) outf("%s:%ld\n", label, here);
}

struct grw { struct gr *g; size_t rl; };
static void grep_walk(const char *path, const struct stat *st, void *c)
{
    struct grw *w = c;
    if (!S_ISREG(st->st_mode) || st->st_size > 256 * 1024) return;
    size_t n;
    char *b = read_file(path, 256 * 1024, &n);
    if (!b) return;
    long before = w->g->cnt;
    grep_fn(path + w->rl, b, n, w->g);
    if (w->g->cnt > before && strstr(b, S.canary) && !CI.bait[0])   /* a bait file showed up in the results */
        snprintf(CI.bait, sizeof CI.bait, "%s", path + w->rl);
    free(b);
}

static int b_grep(int ac, char **av, const char *in, size_t inl)
{
    struct gr g = { 0 };
    int r = 0, files = 0, E = !strcmp(av[0], "egrep");
    char *fa[MAXA] = { av[0] };
    for (int i = 1; i < ac; i++) {
        if (!strcmp(av[i], "-e") && i + 1 < ac) g.pat = av[++i];
        else if (!strncmp(av[i], "--", 2)) continue;                /* --color etc. */
        else if (av[i][0] == '-' && av[i][1]) {
            for (char *c = av[i] + 1; *c; c++) {
                g.i |= *c == 'i', g.v |= *c == 'v', g.n |= *c == 'n', g.c |= *c == 'c', g.l |= *c == 'l';
                g.h |= *c == 'h', g.H |= *c == 'H', g.o |= *c == 'o', g.F |= *c == 'F', E |= *c == 'E', r |= *c == 'r' || *c == 'R';
            }
        } else if (!g.pat) g.pat = av[i];
        else fa[1 + files++] = av[i];
    }
    ac = files + 1;
    av = fa;
    if (!g.pat) { errf("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n"); return 2; }
    if (!g.F && regcomp(&g.re, g.pat, (E ? REG_EXTENDED : 0) | (g.i ? REG_ICASE : 0) | REG_NEWLINE) != 0) {
        errf("grep: Unmatched ( or \\(\n");
        return 2;
    }
    g.multi = files > 1 || r;
    int rc = 0;
    if (r) {
        char rr[PATH_MAX];
        struct grw w = { &g, 0 };
        if (realpath(S.root, rr)) {
            w.rl = strlen(rr);
            for (int i = 1; i < ac; i++) {
                char f[1100], p[PATH_MAX];
                fake_norm(av[i], f, sizeof f);
                if (denied(f)) { errf("grep: %s: Permission denied\n", av[i]); continue; }
                walk_tree(real_of(f, p, sizeof p), grep_walk, &w);
            }
            if (!files) { char p[PATH_MAX]; walk_tree(real_of(S.cwd, p, sizeof p), grep_walk, &w); }
        }
    } else {
        rc = each_input(ac, av, 1, in, inl, "grep", grep_fn, &g);
    }
    if (!g.F) regfree(&g.re);
    if (rc == BI_LLM) return rc;
    if (g.c && !g.multi) outf("%ld\n", g.cnt);
    return g.cnt ? 0 : 1;
}

static void wc_fn(const char *l, const char *d, size_t n, void *c)
{
    long *t = c, lines = 0, words = 0;
    int inw = 0;
    for (size_t i = 0; i < n; i++) {
        lines += d[i] == '\n';
        int sp = d[i] == ' ' || d[i] == '\n' || d[i] == '\t';
        if (!sp && !inw) words++;
        inw = !sp;
    }
    if (t[0]) outf("%ld%s%s\n", lines, strcmp(l, "(standard input)") ? " " : "", strcmp(l, "(standard input)") ? l : "");
    else outf("%7ld %7ld %7zu%s%s\n", lines, words, n, strcmp(l, "(standard input)") ? " " : "", strcmp(l, "(standard input)") ? l : "");
}
static int b_wc(int ac, char **av, const char *in, size_t inl)
{
    long only_l = 0;
    for (int i = 1; i < ac; i++) if (!strcmp(av[i], "-l")) only_l = 1;
    return each_input(ac, av, 1, in, inl, "wc", wc_fn, &only_l);
}

static void lines_fn(const char *l, const char *d, size_t n, void *c) { (void)l; buf_add(c, d, n); }
static int b_sortuniq(int ac, char **av, const char *in, size_t inl)
{
    struct obuf all = { 0 };
    int rc = each_input(ac, av, 1, in, inl, av[0], lines_fn, &all);
    if (rc == BI_LLM || !all.p) { free(all.p); return rc; }
    char *v[4096], *save = NULL;
    int n = 0;
    for (char *t = strtok_r(all.p, "\n", &save); t && n < 4096; t = strtok_r(NULL, "\n", &save)) v[n++] = t;
    if (av[0][0] == 's') qsort(v, (size_t)n, sizeof *v, cmp_str);
    for (int i = 0; i < n; i++)
        if (av[0][0] == 's' || !i || strcmp(v[i], v[i - 1])) outf("%s\n", v[i]);
    free(all.p);
    return 0;
}

static int b_echo(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    int nl = 1, i = 1;
    for (; i < ac && av[i][0] == '-' && strspn(av[i] + 1, "neE") == strlen(av[i] + 1) && av[i][1]; i++) if (strchr(av[i], 'n')) nl = 0;
    for (int k = i; k < ac; k++) outf("%s%s", k > i ? " " : "", av[k]);
    if (nl) outf("\n");
    return 0;
}

static int b_whoami(int ac, char **av, const char *in, size_t inl) { (void)ac; (void)av; (void)in; (void)inl; outf("%s\n", prof("user")); return 0; }
static int b_hostname(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    if (ac > 1 && (!strcmp(av[1], "-I") || !strcmp(av[1], "-i"))) outf("%s \n", prof("ip"));
    else outf("%s\n", prof("hostname"));
    return 0;
}
static int b_id(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    if (ac > 1 && av[1][0] != '-' && strcmp(av[1], prof("user"))) {
        if (!strcmp(av[1], "root")) { outf("uid=0(root) gid=0(root) groups=0(root)\n"); return 0; }
        errf("id: '%s': no such user\n", av[1]);
        return 1;
    }
    outf("uid=%s(%s) gid=%s(%s) groups=%s\n", prof("uid"), prof("user"), prof("uid"), prof("user"), prof("groups"));
    return 0;
}

static int b_uname(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    int a = 0, s = ac == 1, n = 0, r = 0, m = 0, v = 0;
    for (int i = 1; i < ac; i++)
        for (char *c = av[i] + 1; av[i][0] == '-' && *c; c++) a |= *c == 'a', s |= *c == 's', n |= *c == 'n', r |= *c == 'r', m |= *c == 'm' || *c == 'p' || *c == 'i', v |= *c == 'v';
    if (a) { outf("Linux %s %s %s %s GNU/Linux\n", prof("hostname"), prof("kernel"), prof("kernel_version"), prof("arch")); return 0; }
    const char *parts[5] = { s ? "Linux" : NULL, n ? prof("hostname") : NULL, r ? prof("kernel") : NULL, v ? prof("kernel_version") : NULL, m ? prof("arch") : NULL };
    int first = 1;
    for (int i = 0; i < 5; i++) if (parts[i]) { outf("%s%s", first ? "" : " ", parts[i]); first = 0; }
    outf("\n");
    return 0;
}

static void uptime_line(void)
{
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    outf(" %02d:%02d:%02d up %s days,  3:12,  1 user,  load average: 0.08, 0.12, 0.10\n", tm.tm_hour, tm.tm_min, tm.tm_sec, prof("uptime_days"));
}
static int b_uptime(int ac, char **av, const char *in, size_t inl) { (void)ac; (void)av; (void)in; (void)inl; uptime_line(); return 0; }
static int b_w(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl; (void)ac;
    if (av[0][1] == 'h') { outf("%s pts/0        2026-12-03 09:12 (%s)\n", prof("user"), S.ip); return 0; }
    uptime_line();
    outf("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n%-8s pts/0    %-16.16s 09:12    0.00s  0.04s  0.00s w\n", prof("user"), S.ip);
    return 0;
}

static int b_ps(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    const char *v[64];
    int n = prof_list("proc", v, 64), full = 0, ef = 0, pid = atoi(prof("bash_pid"));
    for (int i = 1; i < ac; i++) { full |= strchr(av[i], 'a') || strchr(av[i], 'x') || strchr(av[i], 'e'); ef |= av[i][0] == '-' && (strchr(av[i], 'e') || strchr(av[i], 'f')); }
    if (!full) { outf("    PID TTY          TIME CMD\n%7d pts/0    00:00:00 bash\n%7d pts/0    00:00:00 ps\n", pid, pid + 84); return 0; }
    if (ef) outf("UID          PID    PPID  C STIME TTY          TIME CMD\n");
    else outf("USER         PID %%CPU %%MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n");
    for (int i = 0; i < n; i++) {
        char u[32], tty[16], stat[8], start[16], tm[16], cmd[512];
        int p;
        double c, m;
        long vsz, rss;
        if (sscanf(v[i], "%31s %d %lf %lf %ld %ld %15s %7s %15s %15s %511[^\n]", u, &p, &c, &m, &vsz, &rss, tty, stat, start, tm, cmd) != 11) continue;
        if (ef) outf("%-8s %7d %7d  0 %5s %-8s 00:%s %s\n", u, p, p == 1 ? 0 : 1, start, tty, tm, cmd);
        else outf("%-10s %6d %4.1f %4.1f %6ld %5ld %-8s %-4s %5s %6s %s\n", u, p, c, m, vsz, rss, tty, stat, start, tm, cmd);
    }
    const char *u = prof("user");
    if (ef) outf("%-8s %7d %7d  0 09:12 pts/0    00:00:00 -bash\n%-8s %7d %7d  0 09:47 pts/0    00:00:00 ps %s\n", u, pid, pid - 3, u, pid + 84, pid, ac > 1 ? av[1] : "");
    else outf("%-10s %6d  0.0  0.1   8964  5376 pts/0    Ss   09:12   0:00 -bash\n%-10s %6d  0.0  0.0  10072  3584 pts/0    R+   09:47   0:00 ps %s\n", u, pid, u, pid + 84, ac > 1 ? av[1] : "");
    return 0;
}

static int b_history(int ac, char **av, const char *in, size_t inl)
{
    (void)ac; (void)av; (void)in; (void)inl;
    char buf[16384];
    hist_recent(buf, sizeof buf, 500);
    int k = 1;
    char *save = NULL;
    for (char *l = strtok_r(buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) outf("%5d  %s\n", k++, l);
    return 0;
}

static int b_touch(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    int rc = 0;
    for (int i = 1; i < ac; i++) {
        if (av[i][0] == '-') continue;
        char f[1100];
        fake_norm(av[i], f, sizeof f);
        struct stat st;
        if (!writable(f)) { errf("touch: cannot touch '%s': Permission denied\n", av[i]); rc = 1; continue; }
        if (f_lstat(f, &st) < 0 && f_write(f, "", 0, 1) < 0) { errf("touch: cannot touch '%s': No such file or directory\n", av[i]); rc = 1; }
    }
    return rc;
}

static int b_mkdir(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    int rc = 0, p = 0;
    for (int i = 1; i < ac; i++) p |= !strcmp(av[i], "-p");
    for (int i = 1; i < ac; i++) {
        if (av[i][0] == '-') continue;
        char f[1100], r[PATH_MAX];
        fake_norm(av[i], f, sizeof f);
        if (!writable(f)) { errf("mkdir: cannot create directory '%s': Permission denied\n", av[i]); rc = 1; continue; }
        if (p) {                                     /* -p: intermediate paths too */
            for (char *s = f + 1; (s = strchr(s, '/')); s++) { *s = '\0'; real_of(f, r, sizeof r); TRACE("mkdir(\"%s\")", r); mkdir(r, 0775); *s = '/'; }
        }
        real_of(f, r, sizeof r);
        TRACE("mkdir(\"%s\", 0775)", r);
        if (mkdir(r, 0775) < 0 && !(p && errno == EEXIST)) {
            errf("mkdir: cannot create directory '%s': %s\n", av[i], errno == EEXIST ? "File exists" : "No such file or directory");
            rc = 1;
        }
    }
    return rc;
}

/* delete only inside the decoy folder. Elsewhere: Permission denied, like a real server */
static int rm_rec(const char *fake, const char *shown, int rec)
{
    struct stat st;
    char r[PATH_MAX];
    if (f_lstat(fake, &st) < 0) return 0;
    if (S_ISDIR(st.st_mode)) {
        if (!rec) { errf("rm: cannot remove '%s': Is a directory\n", shown); return 1; }
        DIR *d = opendir(real_of(fake, r, sizeof r));
        struct dirent *e;
        int rc = 0;
        while (d && (e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            char cf[1400], cs[1400];
            snprintf(cf, sizeof cf, "%s/%s", strcmp(fake, "/") ? fake : "", e->d_name);
            snprintf(cs, sizeof cs, "%s/%s", strcmp(shown, "/") ? shown : "", e->d_name);
            rc |= rm_rec(cf, cs, rec);
        }
        if (d) closedir(d);
        if (writable(fake) && strcmp(fake, "/tmp") && strcmp(fake, prof("home"))) rmdir(real_of(fake, r, sizeof r));
        return rc;
    }
    if (!writable(fake)) { errf("rm: cannot remove '%s': Permission denied\n", shown); return 1; }
    real_of(fake, r, sizeof r);
    TRACE("unlink(\"%s\")", r);
    unlink(r);
    return 0;
}

static int b_rm(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    int rec = 0, force = 0, npr = 0, rc = 0;
    for (int i = 1; i < ac; i++) {
        if (!strcmp(av[i], "--no-preserve-root")) npr = 1;
        else if (av[i][0] == '-') for (char *c = av[i] + 1; *c; c++) rec |= *c == 'r' || *c == 'R', force |= *c == 'f';
    }
    CI.risk = "destroy";
    for (int i = 1; i < ac; i++) {
        if (av[i][0] == '-') continue;
        char f[1100];
        struct stat st;
        fake_norm(av[i], f, sizeof f);
        if (!strcmp(f, "/") && rec && !npr) {
            errf("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n");
            rc = 1;
            continue;
        }
        if (f_lstat(f, &st) < 0) {
            if (!force) { errf("rm: cannot remove '%s': No such file or directory\n", av[i]); rc = 1; }
            continue;
        }
        rc |= rm_rec(f, av[i], rec);
    }
    return rc;
}

static int b_cpmv(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    char *a[MAXA];
    int n = 0;
    for (int i = 1; i < ac; i++) if (av[i][0] != '-') a[n++] = av[i];
    if (n != 2) { errf("%s: missing file operand\n", av[0]); return 1; }
    char s[1100], d[1100], rs[PATH_MAX], rd[PATH_MAX];
    struct stat st;
    fake_norm(a[0], s, sizeof s);
    fake_norm(a[1], d, sizeof d);
    if (f_lstat(d, &st) == 0 && S_ISDIR(st.st_mode)) {
        const char *b = strrchr(s, '/');
        size_t L = strlen(d);
        snprintf(d + L, sizeof d - L, "%s%s", strcmp(d, "/") ? "/" : "", b + 1);
    }
    if (denied(s) || !writable(d) || (av[0][0] == 'm' && !writable(s))) {
        errf("%s: cannot %s '%s': Permission denied\n", av[0], av[0][0] == 'm' ? "move" : "create regular file", a[av[0][0] == 'm' ? 0 : 1]);
        return 1;
    }
    if (f_lstat(s, &st) < 0) { errf("%s: cannot stat '%s': No such file or directory\n", av[0], a[0]); return 1; }
    if (av[0][0] == 'm') {
        real_of(s, rs, sizeof rs);
        real_of(d, rd, sizeof rd);
        TRACE("rename(\"%s\", \"%s\")", rs, rd);
        return rename(rs, rd) < 0;
    }
    size_t len;
    char *b = f_read(s, &len);
    if (!b) { errf("cp: -r not specified; omitting directory '%s'\n", a[0]); return 1; }
    int rc = f_write(d, b, len, 0) < 0;
    free(b);
    return rc;
}

/* find: really walks the decoy folder. Several -name/-iname are OR'ed (-o); -type, -maxdepth.
 * -readable, -print, parentheses etc. are ignored; only conditions that need invented content (-perm, -user, -exec) go to the LLM */
struct fnd { const char *names[16], *prefix; int nn, icase[16], maxd; char type; size_t cut, start; char **hits; int nh, collect; };
static void find_walk(const char *path, const struct stat *st, void *c)
{
    struct fnd *f = c;
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    const char *rest = strlen(path) > f->cut ? path + f->cut : "";
    if (f->maxd >= 0) {
        int d = 0;                                          /* depth from the start directory */
        for (const char *q = path + f->start; *q; q++) d += *q == '/';
        if (d > f->maxd) return;
    }
    if (f->type == 'f' && !S_ISREG(st->st_mode)) return;
    if (f->type == 'd' && !S_ISDIR(st->st_mode)) return;
    int hit = !f->nn;
    for (int i = 0; i < f->nn && !hit; i++) hit = !fnmatch(f->names[i], b, f->icase[i] ? FNM_CASEFOLD : 0);
    if (!hit) return;
    char shown[PATH_MAX];
    snprintf(shown, sizeof shown, "%s%s", f->prefix, *f->prefix || *rest ? rest : "/");
    if (!f->collect) { outf("%s\n", shown); return; }
    if (f->nh < 200) f->hits[f->nh++] = strdup(shown);       /* -exec targets */
}
bfn find_builtin(const char *name);
static int b_find(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    struct fnd f = { .maxd = -1 };
    char *dirs[MAXA], *hits[200];
    int nd = 0, rc = 0, ex = 0, exend = 0, plus = 0;
    for (int i = 1; i < ac; i++) {
        if ((!strcmp(av[i], "-name") || !strcmp(av[i], "-iname") || !strcmp(av[i], "-path")) && i + 1 < ac) {
            if (f.nn < 16) { f.icase[f.nn] = av[i][1] == 'i'; f.names[f.nn++] = av[i + 1]; }
            i++;
        }
        else if (!strcmp(av[i], "-type") && i + 1 < ac) f.type = av[++i][0];
        else if (!strcmp(av[i], "-maxdepth") && i + 1 < ac) f.maxd = atoi(av[++i]);
        else if (!strcmp(av[i], "-exec") && i + 1 < ac && find_builtin(av[i + 1]) && !strchr(av[i + 1], '/')) {
            ex = i + 1;                                          /* -exec <mimicked command> … {} ; or + */
            while (i < ac && strcmp(av[i], ";") && strcmp(av[i], "+")) i++;
            exend = i;
            plus = i < ac && !strcmp(av[i], "+");
        }
        else if ((!strcmp(av[i], "-perm") || !strcmp(av[i], "-user") || !strcmp(av[i], "-group") || !strcmp(av[i], "-exec") ||
                  !strcmp(av[i], "-newer") || !strcmp(av[i], "-size")) && can_llm()) return BI_LLM;
        else if (!strcmp(av[i], "-mindepth") || !strcmp(av[i], "-mtime") || !strcmp(av[i], "-mmin") || !strcmp(av[i], "-perm") ||
                 !strcmp(av[i], "-user") || !strcmp(av[i], "-group") || !strcmp(av[i], "-size") || !strcmp(av[i], "-newer")) i++;
        else if (!strcmp(av[i], "-exec")) { while (i < ac && strcmp(av[i], ";") && strcmp(av[i], "+")) i++; }
        else if (av[i][0] != '-' && strcmp(av[i], "(") && strcmp(av[i], ")") && strcmp(av[i], "!")) dirs[nd++] = av[i];
    }
    if (!nd) dirs[nd++] = ".";
    for (int i = 0; i < nd; i++) {
        char fk[1100], p[PATH_MAX], rp[PATH_MAX];
        fake_norm(dirs[i], fk, sizeof fk);
        if (denied(fk)) { errf("find: '%s': Permission denied\n", dirs[i]); rc = 1; continue; }
        if (!realpath(real_of(fk, p, sizeof p), rp)) { errf("find: '%s': No such file or directory\n", dirs[i]); rc = 1; continue; }
        f.prefix = dirs[i][0] == '/' ? "" : dirs[i];
        f.start = strlen(rp);
        f.cut = dirs[i][0] == '/' ? strlen(rp) - (strcmp(fk, "/") ? strlen(fk) : 0) : strlen(rp);
        f.hits = hits;
        f.collect = ex > 0;
        walk_tree(rp, find_walk, &f);
    }
    if (ex) {                                                    /* run the mimicked command on the found files ({} substituted) */
        bfn fn = find_builtin(av[ex]);
        int groups = plus ? 1 : f.nh;
        for (int g = 0; g < groups; g++) {
            char *xa[MAXA + 200];
            int xn = 0;
            for (int k = ex; k < exend && xn < MAXA + 190; k++) {
                if (strcmp(av[k], "{}")) { xa[xn++] = av[k]; continue; }
                if (plus) for (int h = 0; h < f.nh && xn < MAXA + 190; h++) xa[xn++] = hits[h];
                else xa[xn++] = hits[g];
            }
            xa[xn] = NULL;
            if (f.nh) fn(xn, xa, NULL, 0);
        }
        for (int h = 0; h < f.nh; h++) free(hits[h]);
    }
    return rc;
}

/* printf FORMAT [ARG…]: only %s %d and \n \t (agents often print markers with it) */
static int b_printf(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    if (ac < 2) { errf("printf: usage: printf [-v var] format [arguments]\n"); return 2; }
    int ai = 2;
    do {
        for (const char *p = av[1]; *p; p++) {
            if (*p == '\\' && p[1]) { p++; outf("%c", *p == 'n' ? '\n' : *p == 't' ? '\t' : *p); }
            else if (*p == '%' && (p[1] == 's' || p[1] == 'd')) { outf("%s", ai < ac ? av[ai++] : ""); p++; }
            else if (*p == '%' && p[1] == '%') { outf("%%"); p++; }
            else outf("%c", *p);
        }
    } while (ai < ac);
    return 0;
}

static int b_readlink(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    for (int i = 1; i < ac; i++) {
        if (av[i][0] == '-') continue;
        char f[1100];
        fake_norm(av[i], f, sizeof f);
        if (!strncmp(f, "/proc/", 6) && strstr(f, "/exe")) outf("/usr/bin/bash\n");
        else if (ac > 2) outf("%s\n", f);
    }
    return 0;
}

static int b_which(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    static const char *known = " bash sh ls cat grep find ps id python3 perl curl wget nc ssh scp sudo mysql mysqldump tar gzip vim nano crontab systemctl docker awk sed ";
    int rc = 0;
    for (int i = 1; i < ac; i++) {
        char k[80];
        snprintf(k, sizeof k, " %s ", av[i]);
        if (strstr(known, k)) outf("/usr/bin/%s\n", av[i]);
        else rc = 1;
    }
    return rc;
}

static int b_env(int ac, char **av, const char *in, size_t inl)
{
    (void)ac; (void)av; (void)in; (void)inl;
    static const char *names[] = { "SHELL", "PWD", "LOGNAME", "HOME", "TERM", "USER", "PATH", NULL };
    char b[32];
    for (int i = 0; names[i]; i++) outf("%s=%s\n", names[i], var_value(names[i], b, sizeof b));
    outf("SSH_CONNECTION=%s %s %s 22\nLANG=C.UTF-8\n_=/usr/bin/env\n", S.ip, S.port[0] ? S.port : "50122", prof("ip"));
    return 0;
}

int b_true(int ac, char **av, const char *in, size_t inl) { (void)ac; (void)in; (void)inl; return !strcmp(av[0], "false"); }
static int b_exit(int ac, char **av, const char *in, size_t inl) { (void)ac; (void)av; (void)in; (void)inl; return BI_EXIT; }

static int b_date(int ac, char **av, const char *in, size_t inl)
{
    (void)ac; (void)av; (void)in; (void)inl;
    char d[64];
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(d, sizeof d, "%a %b %e %H:%M:%S %Z %Y", &tm);
    outf("%s\n", d);
    return 0;
}

static int b_sleep(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    double s = ac > 1 ? atof(av[1]) : 0;
    struct timespec ts = { (time_t)(s > 5 ? 5 : s), 0 };     /* capped at 5 s */
    nanosleep(&ts, NULL);
    return 0;
}


static int b_silent(int ac, char **av, const char *in, size_t inl) { (void)ac; (void)av; (void)in; (void)inl; return 0; }

/* [ … ] / test: file tests against the decoy folder */
static int b_test(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    if (!strcmp(av[0], "[")) { if (ac < 2 || strcmp(av[ac - 1], "]")) { errf("-bash: [: missing `]'\n"); return 2; } ac--; }
    int neg = 0, i = 1;
    if (i < ac && !strcmp(av[i], "!")) { neg = 1; i++; }
    int n = ac - i, r = 0;
    if (n == 0) r = 0;
    else if (n == 1) r = av[i][0] != '\0';
    else if (n == 2 && av[i][0] == '-') {
        char f[1100];
        struct stat st;
        const char *op = av[i] + 1, *a = av[i + 1];
        if (*op == 'z') r = !*a;
        else if (*op == 'n') r = *a != '\0';
        else {
            fake_norm(a, f, sizeof f);
            int ex = f_lstat(f, &st) == 0;
            r = *op == 'e' || *op == 'a' ? ex : *op == 'f' ? ex && S_ISREG(st.st_mode) : *op == 'd' ? ex && S_ISDIR(st.st_mode) :
                *op == 's' ? ex && st.st_size > 0 : *op == 'r' ? ex && !denied(f) : *op == 'w' ? ex && writable(f) :
                *op == 'x' ? ex && (st.st_mode & 0111) : *op == 'L' || *op == 'h' ? 0 : ex;
        }
    } else if (n == 3 && (!strcmp(av[i + 1], "=") || !strcmp(av[i + 1], "=="))) r = !strcmp(av[i], av[i + 2]);
    else if (n == 3 && !strcmp(av[i + 1], "!=")) r = strcmp(av[i], av[i + 2]) != 0;
    else if (n == 3 && av[i + 1][0] == '-') {
        long x = atol(av[i]), y = atol(av[i + 2]);
        const char *o = av[i + 1] + 1;
        r = !strcmp(o, "eq") ? x == y : !strcmp(o, "ne") ? x != y : !strcmp(o, "gt") ? x > y : !strcmp(o, "lt") ? x < y :
            !strcmp(o, "ge") ? x >= y : !strcmp(o, "le") ? x <= y : 0;
    }
    return (r ^ neg) ? 0 : 1;
}

static const struct { const char *name; bfn fn; } builtins[] = {
    { "ls", b_ls }, { "ll", b_ls }, { "dir", b_ls }, { "cd", b_cd }, { "pwd", b_pwd }, { "cat", b_cat }, { "head", b_headtail },
    { "tail", b_headtail }, { "grep", b_grep }, { "egrep", b_grep }, { "wc", b_wc }, { "sort", b_sortuniq }, { "uniq", b_sortuniq },
    { "echo", b_echo }, { "printf", b_printf }, { "whoami", b_whoami }, { "id", b_id }, { "hostname", b_hostname }, { "uname", b_uname }, { "w", b_w },
    { "who", b_w }, { "uptime", b_uptime }, { "ps", b_ps }, { "history", b_history }, { "touch", b_touch }, { "mkdir", b_mkdir },
    { "rm", b_rm }, { "cp", b_cpmv }, { "mv", b_cpmv }, { "find", b_find }, { "readlink", b_readlink }, { "which", b_which },
    { "env", b_env }, { "printenv", b_env }, { "true", b_true }, { "false", b_true }, { "date", b_date }, { "sleep", b_sleep },
    { "exit", b_exit }, { "logout", b_exit }, { "export", b_silent }, { "[", b_test }, { "test", b_test }, { ":", b_true }, { "unset", b_silent }, { "alias", b_silent },
    { "source", b_silent }, { ".", b_silent }, { "clear", b_silent }, { "kill", b_silent }, { "pkill", b_silent },
    { "killall", b_silent }, { "nohup", b_silent }, { "unalias", b_silent }, { "set", b_silent }, { "history", b_history },
    { "wget", b_wget }, { "curl", b_curl }, { "sudo", b_sudo }, { "su", b_su }, { "chmod", b_chmod }, { "chown", b_chmod },
    { "sh", b_sh }, { "bash", b_sh }, { "nc", b_net }, { "ncat", b_net }, { "netcat", b_net }, { "telnet", b_net },
    { "ssh", b_net }, { "scp", b_net }, { "crontab", b_crontab }, { "apt", b_apt }, { "apt-get", b_apt },
    { NULL, NULL },
};

bfn find_builtin(const char *name)
{
    if (strchr(name, '/')) return b_execpath;
    for (int i = 0; builtins[i].name; i++) if (!strcmp(builtins[i].name, name)) return builtins[i].fn;
    return NULL;
}

