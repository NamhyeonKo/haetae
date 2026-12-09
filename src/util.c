/* util.c — global state, trace, result lists, directory walk and other shared helpers */
#include "haetae.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int g_trace, g_color, g_interactive, g_think, g_ko;
const char *g_authlog_path;

/* HAETAE_LANG=ko|en wins; otherwise the locale (LC_ALL, LC_MESSAGES, LANG) decides. Default English. */
void lang_init(void)
{
    const char *v = getenv("HAETAE_LANG");
    if (!v || !*v) v = getenv("LC_ALL");
    if (!v || !*v) v = getenv("LC_MESSAGES");
    if (!v || !*v) v = getenv("LANG");
    g_ko = v && !strncmp(v, "ko", 2);
}
volatile sig_atomic_t g_cancel, g_alarm;

void trace_printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs(g_color ? "\033[90m[trace] " : "[trace] ", stderr);
    vfprintf(stderr, fmt, ap);
    fputs(g_color ? "\033[0m\n" : "\n", stderr);
    va_end(ap);
}

void fl_add(struct finding_list *l, const char *line)
{
    if (l->n == l->cap) {
        int cap = l->cap ? l->cap * 2 : 32;
        char **v = realloc(l->v, cap * sizeof *v);
        if (!v) return;
        l->v = v;
        l->cap = cap;
    }
    if ((l->v[l->n] = strdup(line))) l->n++;
}

void fl_free(struct finding_list *l)
{
    for (int i = 0; i < l->n; i++) free(l->v[i]);
    free(l->v);
    l->v = NULL;
    l->n = l->cap = 0;
}

int level_rank(const char *line)
{
    if (!strncmp(line, "HIGH", 4)) return 0;
    if (!strncmp(line, "MEDIUM", 6)) return 1;
    if (!strncmp(line, "LOW", 3)) return 2;
    return 3;
}

const char *level_color(const char *level)
{
    static const char *c[] = { "\033[1;31m", "\033[33m", "\033[32m", "\033[90m" };
    return g_color ? c[level_rank(level)] : "";
}

const char *color_reset(void) { return g_color ? "\033[0m" : ""; }

/* "LEVEL\ttool\ttarget\tdesc" → f[0..3] (copied into buf, then split) */
void split_finding(const char *line, char *buf, size_t n, char *f[4])
{
    char *p = buf;
    snprintf(buf, n, "%s", line);
    f[0] = f[1] = f[2] = f[3] = "";
    for (int k = 0; k < 3 && p; k++) f[k] = strsep(&p, "\t");
    if (p) f[3] = p;
}

/* print highest risk first */
void print_findings(const struct finding_list *l)
{
    for (int r = 0; r < 4; r++)
        for (int i = 0; i < l->n; i++) {
            if (level_rank(l->v[i]) != r) continue;
            char buf[LINE_MAX_LEN], *f[4];
            split_finding(l->v[i], buf, sizeof buf, f);
            printf("%s%-6s%s %-7s %s  %s\n", level_color(f[0]), f[0], color_reset(),
                   f[1], f[2], f[3]);
        }
    fflush(stdout);
}

/* Does not follow symlinks (lstat). Depth 8, at most 100,000 files */
struct walk { walk_fn fn; void *ctx; long count; };

static void walk_rec(struct walk *w, const char *dir, int depth)
{
    TRACE("opendir(\"%s\")", dir);
    DIR *d = opendir(dir);
    if (!d) {
        if (errno != EACCES)
            fprintf(stderr, "haetae: opendir %s: %s\n", dir, strerror(errno));
        return;
    }
    struct dirent *e;
    while ((e = readdir(d)) && w->count < 100000) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char p[PATH_MAX];
        struct stat st;
        if (snprintf(p, sizeof p, "%s/%s", strcmp(dir, "/") ? dir : "", e->d_name)
            >= (int)sizeof p) continue;
        TRACE("lstat(\"%s\")", p);
        if (lstat(p, &st) < 0) continue;
        w->count++;
        w->fn(p, &st, w->ctx);
        if (S_ISDIR(st.st_mode) && depth < 8 && strcmp(p, "/proc") && strcmp(p, "/sys"))
            walk_rec(w, p, depth + 1);
    }
    closedir(d);
}

int walk_tree(const char *root, walk_fn fn, void *ctx)
{
    char rp[PATH_MAX];
    struct stat st;
    struct walk w = { fn, ctx, 0 };
    if (!realpath(root, rp)) return -1;   /* make result paths absolute */
    TRACE("lstat(\"%s\")", rp);
    if (lstat(rp, &st) < 0) return -1;
    fn(rp, &st, ctx);
    if (S_ISDIR(st.st_mode)) walk_rec(&w, rp, 1);
    return 0;
}

const char *haetae_dir(void)
{
    static char path[PATH_MAX];
    if (!path[0]) {
        const char *home = getenv("HOME");
        if (!home || !*home) {
            struct passwd *pw = getpwuid(getuid());
            home = pw ? pw->pw_dir : "/tmp";
        }
        snprintf(path, sizeof path, "%s/.haetae", home);
        TRACE("mkdir(\"%s\", 0700)", path);
        if (mkdir(path, 0700) < 0 && errno != EEXIST)
            fprintf(stderr, "haetae: mkdir %s: %s\n", path, strerror(errno));
    }
    return path;
}

const char *uid_name(uid_t uid)
{
    static char buf[32];
    TRACE("getpwuid(%u)", (unsigned)uid);
    struct passwd *pw = getpwuid(uid);
    if (pw) return pw->pw_name;
    snprintf(buf, sizeof buf, "%u", (unsigned)uid);
    return buf;
}

/* 2026-12-01T10:30:00+09:00 */
void now_iso(char *buf, size_t n)
{
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    size_t k = strftime(buf, n, "%Y-%m-%dT%H:%M:%S%z", &tm);
    if (k >= 5 && k + 1 < n) {             /* +0900 -> +09:00 */
        memmove(buf + k - 1, buf + k - 2, 3);
        buf[k - 2] = ':';
    }
}

uint64_t fnv1a(const void *p, size_t n, uint64_t h)
{
    const unsigned char *c = p;
    while (n--) { h ^= *c++; h *= 1099511628211ULL; }
    return h;
}

int write_all(int fd, const char *buf, size_t n)
{
    while (n) {
        ssize_t k = write(fd, buf, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        buf += k;
        n -= (size_t)k;
    }
    return 0;
}

void fmt_time(time_t t, char *buf, size_t n)
{
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, n, "%Y-%m-%d %H:%M", &tm);
}

/* read the whole file (at most max bytes) into a NUL-terminated buffer */
char *read_file(const char *path, size_t max, size_t *len)
{
    TRACE("open(\"%s\") ; read", path);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) { close(fd); errno = EINVAL; return NULL; }
    size_t cap = (size_t)st.st_size < max ? (size_t)st.st_size : max, got = 0;
    char *buf = malloc(cap + 1);
    ssize_t k;
    while (buf && got < cap && ((k = read(fd, buf + got, cap - got)) > 0 || (k < 0 && errno == EINTR)))
        if (k > 0) got += (size_t)k;
    close(fd);
    if (!buf) return NULL;
    buf[got] = '\0';
    if (len) *len = got;
    return buf;
}

/* API key, course convention: openai_key.key (the key alone, one line) next to the executable.
 * OPENAI_API_KEY in the environment wins. The key is put into the environment so llm_helper (fork+execl) inherits it. */
void key_load(void)
{
    const char *e = getenv("OPENAI_API_KEY");
    if (e && *e) return;
    char path[PATH_MAX];
    ssize_t k = readlink("/proc/self/exe", path, sizeof path - 32);
    if (k <= 0) return;
    path[k] = '\0';
    char *slash = strrchr(path, '/');
    strcpy(slash ? slash + 1 : path, "openai_key.key");
    struct stat st;
    TRACE("stat(\"%s\")  [API key file]", path);
    if (stat(path, &st) < 0) return;
    if (st.st_mode & 077)
        fprintf(stderr, T("haetae: %s is readable by other users (chmod 600 %s)\n", "haetae: %s 파일을 다른 사용자도 읽을 수 있습니다 (chmod 600 %s)\n"), path, path);
    size_t n;
    char *s = read_file(path, 512, &n);
    if (!s) return;
    char *b = s + strspn(s, " \t\r\n");
    b[strcspn(b, " \t\r\n")] = '\0';
    if (*b) setenv("OPENAI_API_KEY", b, 1);              /* replaces an empty exported value; a non-empty one returned above */
    memset(s, 0, n);
    free(s);
}

/* ---------- fake root for demos ---------- */
static const char *sys_root(void)
{
    const char *r = getenv("HAETAE_ROOT");
    return r && *r ? r : NULL;
}

int sys_root_set(void) { return sys_root() != NULL; }

const char *arg_path(const char *p, char *buf, size_t n)
{
    return sys_root_set() && p[0] == '/' ? sys_path(p, buf, n) : p;
}

void strip_root(char *s)
{
    static char rp[PATH_MAX];
    static size_t L;
    if (!sys_root_set()) return;
    if (!L && realpath(sys_root(), rp)) L = strlen(rp);
    for (char *p; L && (p = strstr(s, rp)) && p[L] == '/';) memmove(p, p + L, strlen(p + L) + 1);
}

/* always fills buf and returns it (callers may use buf directly) */
const char *sys_path(const char *p, char *buf, size_t n)
{
    const char *r = sys_root();
    snprintf(buf, n, "%s%s", r ? r : "", p);
    return buf;
}

int in_tmp_dir(const char *p)
{
    return !strncmp(p, "/tmp/", 5) || !strncmp(p, "/var/tmp/", 9) || !strncmp(p, "/dev/shm/", 9);
}

/* Command patterns common in intrusions (shared by cron, systemd and shell init files) */
const char *suspicious_cmd(const char *s)
{
    static const struct { const char *a, *b, *why, *why_ko; } pat[] = {
        { "/dev/tcp/", NULL, "reverse shell (/dev/tcp)", "리버스 쉘 (/dev/tcp)" },
        { "bash -i", NULL, "interactive shell connection (bash -i)", "대화형 쉘 연결 (bash -i)" },
        { "nc ", " -e", "netcat shell (nc -e)", "netcat 쉘 연결 (nc -e)" },
        { "ncat ", " -e", "ncat shell", "ncat 쉘 연결" },
        { "socat ", "exec", "socat shell", "socat 쉘 연결" },
        { "curl ", "| sh", "download and run (curl | sh)", "다운로드 후 바로 실행 (curl | sh)" },
        { "curl ", "|sh", "download and run (curl | sh)", "다운로드 후 바로 실행 (curl | sh)" },
        { "curl ", "| bash", "download and run (curl | bash)", "다운로드 후 바로 실행 (curl | bash)" },
        { "wget ", "| sh", "download and run (wget | sh)", "다운로드 후 바로 실행 (wget | sh)" },
        { "wget ", "|sh", "download and run (wget | sh)", "다운로드 후 바로 실행 (wget | sh)" },
        { "wget ", "| bash", "download and run (wget | bash)", "다운로드 후 바로 실행 (wget | bash)" },
        { "base64 -d", NULL, "runs an encoded command (base64 -d)", "인코딩된 명령 실행 (base64 -d)" },
        { "python -c", "socket", "Python socket shell", "파이썬 소켓 쉘" },
        { "python3 -c", "socket", "Python socket shell", "파이썬 소켓 쉘" },
        { "LD_PRELOAD=", NULL, "library injection (LD_PRELOAD)", "라이브러리 주입 (LD_PRELOAD)" },
        { "chmod +s", NULL, "sets SUID (chmod +s)", "SUID 부여 (chmod +s)" },
        { "/dev/shm/", NULL, "runs from shared-memory folder", "공유메모리 폴더에서 실행" },
    };
    for (size_t i = 0; i < sizeof pat / sizeof pat[0]; i++) {
        const char *a = strstr(s, pat[i].a);
        if (a && (!pat[i].b || strstr(a, pat[i].b))) return T(pat[i].why, pat[i].why_ko);
    }
    return NULL;
}

/* ---------- passwd iteration ---------- */
static FILE *pwf;

void pw_open(void)
{
    char b[4096];
    if (sys_root_set()) {
        pwf = fopen(sys_path("/etc/passwd", b, sizeof b), "r");
    } else {
        TRACE("setpwent()");
        setpwent();
    }
}

struct passwd *pw_next(void)
{
    if (sys_root_set()) return pwf ? fgetpwent(pwf) : NULL;
    return getpwent();
}

void pw_close(void)
{
    if (pwf) { fclose(pwf); pwf = NULL; }
    if (!sys_root_set()) { TRACE("endpwent()"); endpwent(); }
}
