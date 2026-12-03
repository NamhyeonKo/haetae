/* sudoers — 권한 상승 경로: 비밀번호 없는 sudo, 쉘 탈출이 되는 명령 허용, 쓰기 가능한 sudoers 파일. */
#include "haetae.h"
#include "exception.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static emit_fn E;
static int files, denied;

/* sudo로 허용하면 바로 root 쉘이 되는 명령들 (GTFOBins) */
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
        snprintf(d, sizeof d, "sudoers 파일을 다른 사용자가 수정 가능 (모드 %04o). fix: chmod 0440 %s", st.st_mode & 07777, shown);
        E("HIGH", "sudoers", shown, d);
    } else if (!sys_root_set() && st.st_uid != 0) {
        snprintf(d, sizeof d, "sudoers 파일 소유자가 root가 아님 (%s)", uid_name(st.st_uid));
        E("HIGH", "sudoers", shown, d);
    }
    for (char *save = NULL, *l = strtok_r(buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        l += strspn(l, " \t");
        if (!*l || *l == '#' || !strncmp(l, "Cmnd_Alias", 10) || !strncmp(l, "User_Alias", 10) ||
            !strncmp(l, "Host_Alias", 10) || !strncmp(l, "Runas_Alias", 11)) continue;
        if (!strncmp(l, "Defaults", 8)) {
            if (strstr(l, "!authenticate")) {
                snprintf(d, sizeof d, "모든 sudo에 비밀번호 확인을 끔: %s", l);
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
            snprintf(d, sizeof d, "%s가 비밀번호 없이 %s: %s", who,
                     all ? "모든 명령을 root로 실행 가능" : "쉘 탈출 가능한 명령을 root로 실행 가능", l);
            if (esc && !all) { size_t L = strlen(d); snprintf(d + L, sizeof d - L, " (%s로 root 쉘 획득 가능)", esc); }
            E("HIGH", "sudoers", who, d);
        } else if (np) {
            snprintf(d, sizeof d, "%s가 비밀번호 없이 실행 가능: %s", who, l);
            E("MEDIUM", "sudoers", who, d);
        } else if (all && strcmp(who, "root") && strcmp(who, "%sudo") && strcmp(who, "%admin")) {
            snprintf(d, sizeof d, "%s에게 전체 root 권한 (비밀번호 필요): %s", who, l);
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
        if (e->d_name[0] == '.' || strchr(e->d_name, '.') || strchr(e->d_name, '~')) continue;  /* sudo도 무시 */
        snprintf(shown, sizeof shown, "/etc/sudoers.d/%s", e->d_name);
        scan(shown);
    }
    if (dp) closedir(dp);
    snprintf(d, sizeof d, "sudoers 파일 %d개 점검%s", files, denied ? " (일부는 root 권한 필요: sudo로 실행)" : "");
    emit("INFO", "sudoers", "-", d);
    return 0;
}

/* The managed file accepts one exact grant. A general sudoers policy needs its own evaluator. */
void exception_collect_sudo(const struct exception_identity *id, struct exception_snapshot *out)
{
    char *text = NULL;
    if (exception_read_source(id, EX_SUDO, out, &text) != EX_INPUT_OK) return;
    static const char suffix[] = "=(root) NOPASSWD: /usr/bin/systemctl restart backup.service";
    char any_host[512], exact_host[512];
    snprintf(any_host, sizeof any_host, "%s ALL%s", id->account, suffix);
    snprintf(exact_host, sizeof exact_host, "%s %s%s", id->account, id->host, suffix);
    int number = 0;
    for (char *cursor = text, *line; (line = strsep(&cursor, "\n")); ) {
        number++;
        line += strspn(line, " \t\r");
        size_t size = strlen(line);
        while (size && strchr(" \t\r", line[size - 1])) line[--size] = '\0';
        if (!*line || (*line == '#' && strncmp(line, "#include", 8))) continue;
        if (strcmp(line, any_host) && strcmp(line, exact_host)) {
            exception_input_error(out, EX_SUDO, number, "전용 sudo 파일에 지원하지 않는 규칙");
            continue;
        }
        struct exception_item item = { .source = EX_SUDO, .line = number };
        exception_add_item(out, &item);
    }
    free(text);
}
