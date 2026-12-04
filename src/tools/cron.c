/* cron — scheduled jobs, the number one persistence method after a compromise.
 * Checks job commands for suspicious patterns, whether the files they run are world-writable (links to perm), and runs from temp folders. */
#include "haetae.h"

#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static emit_fn E;

/* system files must be root-owned and not writable by others (owner check skipped under the fake root) */
static void check_file_perm(const char *shown, const struct stat *st)
{
    char d[LINE_MAX_LEN];
    if (st->st_mode & S_IWOTH) {
        snprintf(d, sizeof d, T("cron file is world-writable (mode %04o). fix: chmod o-w %s", "cron 파일이 누구나 쓸 수 있음 (모드 %04o). fix: chmod o-w %s"), st->st_mode & 07777, shown);
        E("HIGH", "cron", shown, d);
    } else if (!sys_root_set() && st->st_uid != 0) {
        snprintf(d, sizeof d, T("cron file not owned by root (%s)", "cron 파일 소유자가 root가 아님 (%s)"), uid_name(st->st_uid));
        E("HIGH", "cron", shown, d);
    }
}

/* stat absolute paths in the command: risky if world-writable or in a temp folder */
static void check_job(const char *src, const char *user, const char *sched, const char *cmd)
{
    char d[LINE_MAX_LEN], buf[PATH_MAX], tok[PATH_MAX];
    const char *why = suspicious_cmd(cmd);
    if (why) {
        snprintf(d, sizeof d, "%s: [%s %s] %s (%s)", why, sched, user, cmd, src);
        E("HIGH", "cron", src, d);
        return;
    }
    for (const char *p = cmd; (p = strchr(p, '/'));) {
        if (p > cmd && !isspace((unsigned char)p[-1]) && p[-1] != '=' && p[-1] != '"' && p[-1] != '\'') { p++; continue; }
        size_t n = strcspn(p, " \t;|&><\"')");
        snprintf(tok, sizeof tok, "%.*s", (int)n, p);
        p += n;
        struct stat st;
        if (in_tmp_dir(tok)) {
            snprintf(d, sizeof d, T("runs a file from a temp folder: [%s %s] %s (%s)", "임시폴더의 파일을 실행: [%s %s] %s (%s)"), sched, user, cmd, src);
            E("HIGH", "cron", tok, d);
            return;
        }
        sys_path(tok, buf, sizeof buf);
        TRACE("stat(\"%s\")", buf);
        if (stat(sys_path(tok, buf, sizeof buf), &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & S_IWOTH)) {
            snprintf(d, sizeof d, T("file run as %s is world-writable (mode %04o): [%s] %s. fix: chmod o-w %s",
                                    "%s 권한으로 실행되는 파일을 누구나 수정 가능 (모드 %04o): [%s] %s. fix: chmod o-w %s"),
                     user, st.st_mode & 07777, sched, cmd, tok);
            E(!strcmp(user, "root") ? "HIGH" : "MEDIUM", "cron", tok, d);
            return;
        }
    }
    snprintf(d, sizeof d, "[%s %s] %s (%s)", sched, user, cmd, src);
    E(!strcmp(sched, "@reboot") ? "LOW" : "INFO", "cron", src, d);
}

/* has_user: /etc/crontab and cron.d have a user field. In user crontabs the file name is the user */
static int parse_tab(const char *shown, const char *real, int has_user, const char *owner)
{
    size_t len;
    char *buf = read_file(real, 256 * 1024, &len);
    if (!buf) return 0;
    struct stat st;
    if (stat(real, &st) == 0) check_file_perm(shown, &st);
    int jobs = 0;
    for (char *save = NULL, *l = strtok_r(buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        l += strspn(l, " \t");
        if (!*l || *l == '#') continue;
        size_t w = strcspn(l, " \t=");
        if (l[w] == '=') continue;                            /* PATH=..., SHELL=... */
        char sched[64] = "", user[64] = "", *p = l;
        int fields = *l == '@' ? 1 : 5;
        for (int f = 0; f < fields && *p; f++) {
            size_t k = strcspn(p, " \t");
            size_t L = strlen(sched);
            snprintf(sched + L, sizeof sched - L, "%s%.*s", L ? " " : "", (int)k, p);
            p += k;
            p += strspn(p, " \t");
        }
        if (has_user) {
            size_t k = strcspn(p, " \t");
            snprintf(user, sizeof user, "%.*s", (int)k, p);
            p += k;
            p += strspn(p, " \t");
        } else {
            snprintf(user, sizeof user, "%s", owner);
        }
        if (!*p) continue;
        check_job(shown, user, sched, p);
        jobs++;
    }
    free(buf);
    return jobs;
}

static int for_dir(const char *dir, int has_user, int scripts)
{
    char real[PATH_MAX], shown[PATH_MAX], d[LINE_MAX_LEN];
    sys_path(dir, real, sizeof real);
    TRACE("opendir(\"%s\")", real);
    DIR *dp = opendir(sys_path(dir, real, sizeof real));
    if (!dp) return 0;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(dp))) {
        if (e->d_name[0] == '.' || strchr(e->d_name, '~')) continue;
        snprintf(shown, sizeof shown, "%s/%s", dir, e->d_name);
        sys_path(shown, real, sizeof real);
        struct stat st;
        if (lstat(real, &st) < 0 || !S_ISREG(st.st_mode)) continue;
        if (scripts) {                                         /* cron.daily etc.: the file itself is the job */
            check_file_perm(shown, &st);
            size_t len;
            char *body = read_file(real, 64 * 1024, &len);
            const char *why = body ? suspicious_cmd(body) : NULL;
            if (why) {
                snprintf(d, sizeof d, T("%s (periodic script)", "%s (주기 실행 스크립트)"), why);
                E("HIGH", "cron", shown, d);
            } else if (time(NULL) - st.st_mtime < 7 * 86400) {
                char t[32];
                fmt_time(st.st_mtime, t, sizeof t);
                snprintf(d, sizeof d, T("periodic script changed in the last 7 days (modified %s)", "최근 7일 안에 바뀐 주기 실행 스크립트 (수정 %s)"), t);
                E("LOW", "cron", shown, d);
            }
            free(body);
            n++;
        } else {
            n += parse_tab(shown, real, has_user, e->d_name);
        }
    }
    closedir(dp);
    return n;
}

int tool_cron(int argc, char **argv, emit_fn emit)
{
    (void)argc; (void)argv;
    char real[PATH_MAX], d[128];
    E = emit;
    int jobs = parse_tab("/etc/crontab", sys_path("/etc/crontab", real, sizeof real), 1, "root");
    jobs += for_dir("/etc/cron.d", 1, 0);
    jobs += for_dir("/var/spool/cron/crontabs", 0, 0);       /* user crontabs (readable by root only) */
    static const char *dirs[] = { "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly" };
    int scripts = 0;
    for (int i = 0; i < 4; i++) scripts += for_dir(dirs[i], 0, 1);
    snprintf(d, sizeof d, T("checked %d scheduled jobs and %d periodic scripts", "예약 작업 %d개, 주기 실행 스크립트 %d개 점검"), jobs, scripts);
    emit("INFO", "cron", "-", d);
    return 0;
}
