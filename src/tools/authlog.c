/* authlog — authentication log: brute force, and success from the same IP after many failures (likely intrusion).
 * For large logs only the last 2 MB is read (lseek, read). Handles RFC3339 (Ubuntu 24.04) and classic syslog timestamps. */
#include "haetae.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define TAIL (2 * 1024 * 1024)
#define MAX_IP 1024
#define MAX_USERS 8

struct ipstat {
    char ip[48];
    int fails, ok, fails_before_ok;
    char okuser[64];
    struct { char name[64]; int n; } users[MAX_USERS];
    int nusers;
};

static time_t parse_time(const char *line)
{
    struct tm tm = { 0 };
    const char *p;
    if (isdigit((unsigned char)line[0]) && line[4] == '-') {          /* 2026-12-01T10:00:00.123+09:00 */
        if (!(p = strptime(line, "%Y-%m-%dT%H:%M:%S", &tm))) return -1;
        if (*p == '.') while (isdigit((unsigned char)*++p)) {}
        long off = 0;
        int hh, mm;
        if ((*p == '+' || *p == '-') && sscanf(p + 1, "%2d:%2d", &hh, &mm) == 2)
            off = (hh * 3600L + mm * 60L) * (*p == '-' ? -1 : 1);
        return timegm(&tm) - off;
    }
    if (!strptime(line, "%b %d %H:%M:%S", &tm)) return -1;            /* Dec  1 10:00:00 */
    time_t now = time(NULL);
    struct tm lt;
    localtime_r(&now, &lt);
    tm.tm_year = lt.tm_year;
    tm.tm_isdst = -1;
    time_t t = mktime(&tm);
    if (t > now + 86400) { tm.tm_year--; t = mktime(&tm); }
    return t;
}

static struct ipstat *find_ip(struct ipstat *tab, int *n, const char *ip)
{
    for (int i = 0; i < *n; i++) if (!strcmp(tab[i].ip, ip)) return &tab[i];
    if (*n == MAX_IP) return NULL;
    struct ipstat *s = &tab[(*n)++];
    memset(s, 0, sizeof *s);
    snprintf(s->ip, sizeof s->ip, "%s", ip);
    return s;
}

/* "<user> from <ip> ..." → user, ip */
static int parse_user_ip(const char *q, char *user, size_t un, char *ip, size_t in)
{
    const char *f = strstr(q, " from ");
    if (!f || (size_t)(f - q) >= un) return 0;
    snprintf(user, un, "%.*s", (int)(f - q), q);
    f += 6;
    size_t k = strspn(f, "0123456789abcdefABCDEF:.");
    if (!k || k >= in) return 0;
    snprintf(ip, in, "%.*s", (int)k, f);
    return 1;
}

int tool_authlog(int argc, char **argv, emit_fn emit)
{
    int hours = argc ? atoi(argv[0]) : 24;
    char d[LINE_MAX_LEN], defpath[4096];
    const char *path = g_authlog_path ? g_authlog_path : sys_path("/var/log/auth.log", defpath, sizeof defpath);
    TRACE("open(\"%s\", O_RDONLY)", path);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        if (errno != EACCES && errno != ENOENT) return -1;
        emit("INFO", "authlog", path, errno == EACCES ? T("permission denied (use sudo or --log)", "permission denied (sudo 또는 --log 사용)")
                                                                 : T("log file not found (pass --log <path>)", "로그 파일 없음 (--log <경로> 지정)"));
        return 0;
    }
    struct stat st;
    TRACE("fstat(%d)", fd);
    if (fstat(fd, &st) < 0) { close(fd); return -1; }
    off_t start = st.st_size > TAIL ? st.st_size - TAIL : 0;
    TRACE("lseek(%d, %lld, SEEK_SET) ; read(<= 2MB)", fd, (long long)start);
    lseek(fd, start, SEEK_SET);
    char *buf = malloc(TAIL + 1);
    struct ipstat *tab = calloc(MAX_IP, sizeof *tab);
    size_t len = 0;
    ssize_t k;
    while (buf && len < TAIL && ((k = read(fd, buf + len, TAIL - len)) > 0 || (k < 0 && errno == EINTR)))
        if (k > 0) len += (size_t)k;
    close(fd);
    if (!buf || !tab) { free(buf); free(tab); errno = ENOMEM; return -1; }
    buf[len] = '\0';

    TRACE("time()");
    time_t cutoff = time(NULL) - hours * 3600L;
    int ntab = 0, fails = 0, oks = 0;
    char *save = NULL, *line = strtok_r(start ? strchr(buf, '\n') : buf, "\n", &save);
    for (; line; line = strtok_r(NULL, "\n", &save)) {
        time_t t = parse_time(line);
        if (t < 0 || t < cutoff) continue;
        char user[64], ip[48], *q;
        if ((q = strstr(line, "Failed password for "))) {
            q += 20;
            if (!strncmp(q, "invalid user ", 13)) q += 13;
            if (!parse_user_ip(q, user, sizeof user, ip, sizeof ip)) continue;
            struct ipstat *s = find_ip(tab, &ntab, ip);
            if (!s) continue;
            s->fails++;
            fails++;
            int u = 0;
            while (u < s->nusers && strcmp(s->users[u].name, user)) u++;
            if (u == s->nusers && u < MAX_USERS) snprintf(s->users[s->nusers++].name, 64, "%s", user);
            if (u < s->nusers) s->users[u].n++;
        } else if ((q = strstr(line, "Accepted password for ")) || (q = strstr(line, "Accepted publickey for "))) {
            q = strstr(q, " for ") + 5;
            if (!parse_user_ip(q, user, sizeof user, ip, sizeof ip)) continue;
            struct ipstat *s = find_ip(tab, &ntab, ip);
            if (!s) continue;
            s->ok++;
            oks++;
            if (s->fails >= 5 && !s->fails_before_ok) {
                s->fails_before_ok = s->fails;
                snprintf(s->okuser, sizeof s->okuser, "%s", user);
            }
        }
    }
    for (int i = 0; i < ntab; i++) {
        struct ipstat *s = &tab[i];
        char top[200] = "";
        for (int r = 0; r < 3; r++) {                 /* top 3 accounts by attempts */
            int best = -1;
            for (int u = 0; u < s->nusers; u++)
                if (s->users[u].n > 0 && (best < 0 || s->users[u].n > s->users[best].n)) best = u;
            if (best < 0) break;
            size_t L = strlen(top);
            snprintf(top + L, sizeof top - L, "%s%s(%d)", L ? ", " : "", s->users[best].name, s->users[best].n);
            s->users[best].n = -s->users[best].n;
        }
        if (s->fails_before_ok) {
            snprintf(d, sizeof d, T("%d failures, then '%s' logged in (likely successful brute force). Accounts tried: %s",
                                    "실패 %d회 후 '%s' 로그인 성공 (무차별 대입 후 침입 성공 가능성). 시도 계정: %s"),
                     s->fails_before_ok, s->okuser, top);
            emit("HIGH", "authlog", s->ip, d);
        } else if (s->fails >= 20) {
            snprintf(d, sizeof d, T("%d failed logins (brute force). Accounts tried: %s", "로그인 실패 %d회 (무차별 대입). 시도 계정: %s"), s->fails, top);
            emit("MEDIUM", "authlog", s->ip, d);
        }
    }
    snprintf(d, sizeof d, T("last %d hours: %d failed, %d succeeded, %d IPs", "최근 %d시간: 실패 %d건, 성공 %d건, IP %d개"), hours, fails, oks, ntab);
    emit("INFO", "authlog", path, d);
    free(buf);
    free(tab);
    return 0;
}
