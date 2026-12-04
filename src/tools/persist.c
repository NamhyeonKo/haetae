/* persist — persistence outside cron: ld.so.preload (rootkits), rc.local, admin-added systemd services,
 * and shell init files that run at login. */
#include "haetae.h"

#include <dirent.h>
#include <limits.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static emit_fn E;
static int checked;

/* check file contents for suspicious patterns and permissions. Returns 1 if a risk was reported */
static int scan_file(const char *shown, const char *kind)
{
    char real[PATH_MAX], d[LINE_MAX_LEN];
    struct stat st;
    sys_path(shown, real, sizeof real);
    TRACE("lstat(\"%s\")", real);
    if (lstat(real, &st) < 0 || !S_ISREG(st.st_mode)) return 0;
    checked++;
    char *buf = read_file(real, 256 * 1024, NULL);
    int hit = 0;
    for (char *save = NULL, *l = buf ? strtok_r(buf, "\n", &save) : NULL; l && !hit; l = strtok_r(NULL, "\n", &save)) {
        l += strspn(l, " \t");
        if (*l == '#') continue;
        const char *why = suspicious_cmd(l);
        if (!why) continue;
        snprintf(d, sizeof d, "%s: %s \"%.200s\"", kind, why, l);
        E("HIGH", "persist", shown, d);
        hit = 1;
    }
    free(buf);
    if (!hit && (st.st_mode & S_IWOTH)) {
        snprintf(d, sizeof d, T("%s file is world-writable (mode %04o). fix: chmod o-w %s", "%s 파일을 누구나 수정 가능 (모드 %04o). fix: chmod o-w %s"), kind, st.st_mode & 07777, shown);
        E("HIGH", "persist", shown, d);
        hit = 1;
    }
    return hit;
}

static void preload(void)
{
    char real[PATH_MAX], d[LINE_MAX_LEN], libs[300] = "";
    char *buf = read_file(sys_path("/etc/ld.so.preload", real, sizeof real), 64 * 1024, NULL);
    if (!buf) return;
    checked++;
    for (char *save = NULL, *l = strtok_r(buf, "\n \t", &save); l; l = strtok_r(NULL, "\n \t", &save)) {
        if (*l == '#') continue;
        size_t L = strlen(libs);
        snprintf(libs + L, sizeof libs - L, "%s%s", L ? ", " : "", l);
    }
    free(buf);
    if (!*libs) return;
    snprintf(d, sizeof d, T("library force-loaded into every program: %s (almost never on a normal server; possible rootkit)",
                            "모든 프로그램에 강제로 로드되는 라이브러리: %s (정상 서버에서는 거의 없음, 루트킷 의심)"), libs);
    E("HIGH", "persist", "/etc/ld.so.preload", d);
}

static void rc_local(void)
{
    char real[PATH_MAX], d[LINE_MAX_LEN];
    if (scan_file("/etc/rc.local", T("boot script", "부팅 스크립트"))) return;
    char *buf = read_file(sys_path("/etc/rc.local", real, sizeof real), 64 * 1024, NULL);
    int cmds = 0;
    for (char *save = NULL, *l = buf ? strtok_r(buf, "\n", &save) : NULL; l; l = strtok_r(NULL, "\n", &save)) {
        l += strspn(l, " \t");
        if (*l && *l != '#' && strcmp(l, "exit 0")) cmds++;
    }
    free(buf);
    if (cmds) {
        snprintf(d, sizeof d, T("%d command lines run at boot (check their purpose)", "부팅 때 실행되는 명령 %d줄 (용도 확인 필요)"), cmds);
        E("LOW", "persist", "/etc/rc.local", d);
    }
}

/* regular files in /etc/systemd/system = services an admin added (package services live under /lib; only links here) */
static void units(void)
{
    char real[PATH_MAX], shown[PATH_MAX], d[LINE_MAX_LEN], t[32];
    sys_path("/etc/systemd/system", real, sizeof real);
    TRACE("opendir(\"%s\")", real);
    DIR *dp = opendir(real);
    struct dirent *e;
    while (dp && (e = readdir(dp))) {
        size_t n = strlen(e->d_name);
        if (n < 9 || strcmp(e->d_name + n - 8, ".service")) continue;
        snprintf(shown, sizeof shown, "/etc/systemd/system/%s", e->d_name);
        struct stat st;
        if (lstat(sys_path(shown, real, sizeof real), &st) < 0 || !S_ISREG(st.st_mode)) continue;
        if (scan_file(shown, T("systemd service", "systemd 서비스"))) continue;
        char *buf = read_file(real, 64 * 1024, NULL), exec[200] = "?";
        char *x = buf ? strstr(buf, "ExecStart=") : NULL;
        if (x) snprintf(exec, sizeof exec, "%.*s", (int)strcspn(x + 10, "\n"), x + 10);
        free(buf);
        fmt_time(st.st_mtime, t, sizeof t);
        int recent = time(NULL) - st.st_mtime < 7 * 86400;
        snprintf(d, sizeof d, T("%sadmin-added service, ExecStart=%s, modified %s", "%s관리자가 추가한 서비스, ExecStart=%s, 수정 %s"),
                 recent ? T("changed in the last 7 days: ", "최근 7일 안에 ") : "", exec, t);
        E(in_tmp_dir(exec) ? "HIGH" : recent ? "MEDIUM" : "INFO", "persist", shown, d);
    }
    if (dp) closedir(dp);
}

/* accounts sharing a home directory (e.g. toor → /root) are checked once */
static int home_seen(const char *dir, char seen[][256], int *n)
{
    for (int i = 0; i < *n; i++) if (!strcmp(seen[i], dir)) return 1;
    if (*n < 512) snprintf(seen[(*n)++], 256, "%s", dir);
    return 0;
}

static void shell_init(void)
{
    static const char *sys_files[] = { "/etc/profile", "/etc/bash.bashrc", "/etc/environment", NULL };
    static const char *user_files[] = { ".bashrc", ".profile", ".bash_profile", ".bash_login", NULL };
    char real[PATH_MAX], shown[PATH_MAX];
    for (int i = 0; sys_files[i]; i++) scan_file(sys_files[i], T("login shell init", "로그인 쉘 초기화"));
    sys_path("/etc/profile.d", real, sizeof real);
    TRACE("opendir(\"%s\")", real);
    DIR *dp = opendir(real);
    struct dirent *e;
    while (dp && (e = readdir(dp))) {
        if (e->d_name[0] == '.') continue;
        snprintf(shown, sizeof shown, "/etc/profile.d/%s", e->d_name);
        scan_file(shown, T("login shell init", "로그인 쉘 초기화"));
    }
    if (dp) closedir(dp);
    struct passwd *pw;
    static char seenh[512][256];
    int nseenh = 0;
    pw_open();
    while ((pw = pw_next())) {
        if (pw->pw_dir[0] != '/' || !strcmp(pw->pw_dir, "/") || home_seen(pw->pw_dir, seenh, &nseenh)) continue;
        for (int i = 0; user_files[i]; i++) {
            snprintf(shown, sizeof shown, "%s/%s", pw->pw_dir, user_files[i]);
            scan_file(shown, T("user shell init", "사용자 쉘 초기화"));
        }
    }
    pw_close();
}

int tool_persist(int argc, char **argv, emit_fn emit)
{
    (void)argc; (void)argv;
    char d[96];
    E = emit;
    checked = 0;
    preload();
    rc_local();
    units();
    shell_init();
    snprintf(d, sizeof d, T("checked %d persistence-related files", "지속 수단 관련 파일 %d개 점검"), checked);
    emit("INFO", "persist", "-", d);
    return 0;
}
