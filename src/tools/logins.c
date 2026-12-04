/* logins — wtmp (successful logins) and btmp (failed logins). Reads struct utmp records directly with open/read.
 * Secondary evidence that survives auth.log rotation or deletion. */
#include "haetae.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <utmp.h>

#define SHOW_MAX 30

int tool_logins(int argc, char **argv, emit_fn emit)
{
    int hours = argc ? atoi(argv[0]) : 168;
    char real[PATH_MAX], d[LINE_MAX_LEN], t[32], user[UT_NAMESIZE + 1], host[UT_HOSTSIZE + 1], line[UT_LINESIZE + 1];
    time_t cutoff = time(NULL) - hours * 3600L;
    struct utmp u;
    int logins = 0, shown = 0;

    sys_path("/var/log/wtmp", real, sizeof real);
    TRACE("open(\"%s\") ; read(sizeof(struct utmp)=%zu) loop", real, sizeof u);
    int fd = open(real, O_RDONLY);
    if (fd < 0) {
        emit("INFO", "logins", "/var/log/wtmp", errno == ENOENT ? T("no wtmp (no login records)", "wtmp 없음 (로그인 기록 없음)") : T("cannot read wtmp", "wtmp를 읽을 수 없음"));
    } else {
        /* newest records are at the end, so read backwards */
        off_t end = lseek(fd, 0, SEEK_END);
        for (off_t pos = end - (off_t)sizeof u; pos >= 0 && shown < SHOW_MAX; pos -= (off_t)sizeof u) {
            if (lseek(fd, pos, SEEK_SET) < 0 || read(fd, &u, sizeof u) != (ssize_t)sizeof u) break;
            if (u.ut_type != USER_PROCESS) continue;
            time_t when = u.ut_tv.tv_sec;
            if (when < cutoff) break;
            logins++;
            snprintf(user, sizeof user, "%.*s", UT_NAMESIZE, u.ut_user);
            snprintf(host, sizeof host, "%.*s", UT_HOSTSIZE, u.ut_host);
            snprintf(line, sizeof line, "%.*s", UT_LINESIZE, u.ut_line);
            fmt_time(when, t, sizeof t);
            int remote_root = !strcmp(user, "root") && host[0];
            snprintf(d, sizeof d, T("%s%s logged in %s%s (%s, %s)", "%s%s 로그인 %s%s (%s, %s)"), remote_root ? T("remote root login: ", "원격 root 로그인: ") : "", user,
                     host[0] ? "from " : T("locally", "로컬"), host, line, t);
            emit(remote_root ? "MEDIUM" : "INFO", "logins", host[0] ? host : user, d);
            shown++;
        }
        close(fd);
    }

    /* btmp: failed logins (readable by root only) */
    sys_path("/var/log/btmp", real, sizeof real);
    TRACE("open(\"%s\")", real);
    fd = open(real, O_RDONLY);
    int fails = 0;
    if (fd >= 0) {
        struct { char host[UT_HOSTSIZE + 1]; int n; } top[64];
        int ntop = 0;
        while (read(fd, &u, sizeof u) == (ssize_t)sizeof u) {
            if (u.ut_tv.tv_sec < cutoff) continue;
            fails++;
            snprintf(host, sizeof host, "%.*s", UT_HOSTSIZE, u.ut_host);
            int k = 0;
            while (k < ntop && strcmp(top[k].host, host)) k++;
            if (k == ntop && ntop < 64) { snprintf(top[ntop].host, sizeof top[0].host, "%s", host); top[ntop++].n = 0; }
            if (k < ntop) top[k].n++;
        }
        close(fd);
        for (int k = 0; k < ntop; k++)
            if (top[k].n >= 20) {
                snprintf(d, sizeof d, T("%d failed logins (btmp)", "로그인 실패 %d회 (btmp)"), top[k].n);
                emit("MEDIUM", "logins", top[k].host, d);
            }
    }
    snprintf(d, sizeof d, T("last %d hours: %d logins%s", "최근 %d시간 로그인 %d회%s"), hours, logins,
             fd >= 0 ? "" : T(", failed logins (btmp) need root", ", 실패 기록(btmp)은 root만 확인 가능"));
    if (fails) { size_t L = strlen(d); snprintf(d + L, sizeof d - L, T(", %d failed", ", 실패 %d회"), fails); }
    emit("INFO", "logins", "-", d);
    return 0;
}
