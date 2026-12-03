/* cron — 예약 작업. 침해 후 지속(persistence) 수단 1순위.
 * 작업 명령의 의심 패턴, 작업이 실행하는 파일을 누구나 수정할 수 있는지(perm과 연결), 임시폴더 실행을 본다. */
#include "haetae.h"

#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static emit_fn E;

/* 시스템 파일은 root 소유·쓰기 제한이어야 한다 (가짜 루트에서는 소유자 검사 생략) */
static void check_file_perm(const char *shown, const struct stat *st)
{
    char d[LINE_MAX_LEN];
    if (st->st_mode & S_IWOTH) {
        snprintf(d, sizeof d, "cron 파일이 누구나 쓸 수 있음 (모드 %04o). fix: chmod o-w %s", st->st_mode & 07777, shown);
        E("HIGH", "cron", shown, d);
    } else if (!sys_root_set() && st->st_uid != 0) {
        snprintf(d, sizeof d, "cron 파일 소유자가 root가 아님 (%s)", uid_name(st->st_uid));
        E("HIGH", "cron", shown, d);
    }
}

/* 명령 안의 절대경로들을 stat: 누구나 쓸 수 있거나 임시폴더면 위험 */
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
            snprintf(d, sizeof d, "임시폴더의 파일을 실행: [%s %s] %s (%s)", sched, user, cmd, src);
            E("HIGH", "cron", tok, d);
            return;
        }
        sys_path(tok, buf, sizeof buf);
        TRACE("stat(\"%s\")", buf);
        if (stat(sys_path(tok, buf, sizeof buf), &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & S_IWOTH)) {
            snprintf(d, sizeof d, "%s 권한으로 실행되는 파일을 누구나 수정 가능 (모드 %04o): [%s] %s. fix: chmod o-w %s",
                     user, st.st_mode & 07777, sched, cmd, tok);
            E(!strcmp(user, "root") ? "HIGH" : "MEDIUM", "cron", tok, d);
            return;
        }
    }
    snprintf(d, sizeof d, "[%s %s] %s (%s)", sched, user, cmd, src);
    E(!strcmp(sched, "@reboot") ? "LOW" : "INFO", "cron", src, d);
}

/* has_user: /etc/crontab, cron.d 는 사용자 필드가 있다. 사용자 crontab은 파일 이름이 사용자 */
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
        if (scripts) {                                         /* cron.daily 등: 파일 자체가 작업 */
            check_file_perm(shown, &st);
            size_t len;
            char *body = read_file(real, 64 * 1024, &len);
            const char *why = body ? suspicious_cmd(body) : NULL;
            if (why) {
                snprintf(d, sizeof d, "%s (주기 실행 스크립트)", why);
                E("HIGH", "cron", shown, d);
            } else if (time(NULL) - st.st_mtime < 7 * 86400) {
                char t[32];
                fmt_time(st.st_mtime, t, sizeof t);
                snprintf(d, sizeof d, "최근 7일 안에 바뀐 주기 실행 스크립트 (수정 %s)", t);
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
    jobs += for_dir("/var/spool/cron/crontabs", 0, 0);       /* 사용자 crontab (root만 읽기 가능) */
    static const char *dirs[] = { "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly" };
    int scripts = 0;
    for (int i = 0; i < 4; i++) scripts += for_dir(dirs[i], 0, 1);
    snprintf(d, sizeof d, "예약 작업 %d개, 주기 실행 스크립트 %d개 점검", jobs, scripts);
    emit("INFO", "cron", "-", d);
    return 0;
}
