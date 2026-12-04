/* sudoers — privilege-escalation paths: passwordless sudo, allowed commands that escape to a shell, writable sudoers files. */
#include "haetae.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static emit_fn E;
static int files, denied;

/* commands that give a root shell right away when allowed via sudo (GTFOBins) */
static const char *shell_escape(const char *cmds)
{
    static const char *bins[] = { "/vi", "/vim", "/less", "/more", "/find", "/awk", "/python", "/perl",
                                  "/bash", "/sh", "/tar", "/zip", "/env", "/nmap", "/man", "/ed", "/nano",
                                  "/cp", "/tee", "/chmod", "/chown", "/docker", NULL };
    for (int i = 0; bins[i]; i++) {
        const char *p = strstr(cmds, bins[i]);
        if (p) {
            char c = p[strlen(bins[i])];
            if (!c || c == ' ' || c == ',' || c == '\t' || (c >= '0' && c <= '9')) return bins[i] + 1;
        }
    }
    return NULL;
}

static void scan(const char *shown)
{
    char real[PATH_MAX], d[LINE_MAX_LEN];
    struct stat st;
    sys_path(shown, real, sizeof real);
    TRACE("stat(\"%s\")", real);
    if (stat(real, &st) < 0) return;
    char *buf = read_file(real, 256 * 1024, NULL);
    if (!buf) { if (errno == EACCES) denied++; return; }
    files++;
    if (st.st_mode & (S_IWGRP | S_IWOTH)) {
        snprintf(d, sizeof d, T("sudoers file writable by other users (mode %04o). fix: chmod 0440 %s", "sudoers 파일을 다른 사용자가 수정 가능 (모드 %04o). fix: chmod 0440 %s"), st.st_mode & 07777, shown);
        E("HIGH", "sudoers", shown, d);
    } else if (!sys_root_set() && st.st_uid != 0) {
        snprintf(d, sizeof d, T("sudoers file not owned by root (%s)", "sudoers 파일 소유자가 root가 아님 (%s)"), uid_name(st.st_uid));
        E("HIGH", "sudoers", shown, d);
    }
    for (char *save = NULL, *l = strtok_r(buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        l += strspn(l, " \t");
        if (!*l || *l == '#' || !strncmp(l, "Cmnd_Alias", 10) || !strncmp(l, "User_Alias", 10) ||
            !strncmp(l, "Host_Alias", 10) || !strncmp(l, "Runas_Alias", 11)) continue;
        if (!strncmp(l, "Defaults", 8)) {
            if (strstr(l, "!authenticate")) {
                snprintf(d, sizeof d, T("password check disabled for all sudo: %s", "모든 sudo에 비밀번호 확인을 끔: %s"), l);
                E("HIGH", "sudoers", shown, d);
            }
            continue;
        }
        char who[64];
        snprintf(who, sizeof who, "%.*s", (int)strcspn(l, " \t"), l);
        const char *np = strstr(l, "NOPASSWD:");
        const char *cmds = np ? np + 9 : strrchr(l, ')') ? strrchr(l, ')') + 1 : strchr(l, '=') ? strchr(l, '=') + 1 : "";
        cmds += strspn(cmds, " \t");
        int all = !strncmp(cmds, "ALL", 3);
        const char *esc = shell_escape(cmds);
        if (np && (all || esc)) {
            snprintf(d, sizeof d, T("%s can, without a password, %s: %s", "%s가 비밀번호 없이 %s: %s"), who,
                     all ? T("run every command as root", "모든 명령을 root로 실행 가능") : T("run a shell-escape command as root", "쉘 탈출 가능한 명령을 root로 실행 가능"), l);
            if (esc && !all) { size_t L = strlen(d); snprintf(d + L, sizeof d - L, T(" (%s gives a root shell)", " (%s로 root 쉘 획득 가능)"), esc); }
            E("HIGH", "sudoers", who, d);
        } else if (np) {
            snprintf(d, sizeof d, T("%s can run without a password: %s", "%s가 비밀번호 없이 실행 가능: %s"), who, l);
            E("MEDIUM", "sudoers", who, d);
        } else if (all && strcmp(who, "root") && strcmp(who, "%sudo") && strcmp(who, "%admin")) {
            snprintf(d, sizeof d, T("%s has full root rights (password required): %s", "%s에게 전체 root 권한 (비밀번호 필요): %s"), who, l);
            E("LOW", "sudoers", who, d);
        }
    }
    free(buf);
}

int tool_sudoers(int argc, char **argv, emit_fn emit)
{
    (void)argc; (void)argv;
    char real[PATH_MAX], shown[PATH_MAX], d[128];
    E = emit;
    files = denied = 0;
    scan("/etc/sudoers");
    sys_path("/etc/sudoers.d", real, sizeof real);
    TRACE("opendir(\"%s\")", real);
    DIR *dp = opendir(real);
    struct dirent *e;
    while (dp && (e = readdir(dp))) {
        if (e->d_name[0] == '.' || strchr(e->d_name, '.') || strchr(e->d_name, '~')) continue;  /* sudo ignores these too */
        snprintf(shown, sizeof shown, "/etc/sudoers.d/%s", e->d_name);
        scan(shown);
    }
    if (dp) closedir(dp);
    snprintf(d, sizeof d, T("checked %d sudoers files%s", "sudoers 파일 %d개 점검%s"), files, denied ? T(" (some need root: run with sudo)", " (일부는 root 권한 필요: sudo로 실행)") : "");
    emit("INFO", "sudoers", "-", d);
    return 0;
}
