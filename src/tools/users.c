/* users — hidden root (UID 0), system accounts that can log in, world-writable homes, accounts without passwords (shadow). */
#include "haetae.h"

#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>

static int login_shell(const char *s)
{
    static const char *sh[] = { "/bin/bash", "/bin/sh", "/usr/bin/bash", "/usr/bin/sh",
                                "/bin/zsh", "/usr/bin/zsh", "/bin/dash", NULL };
    for (int i = 0; sh[i]; i++) if (!strcmp(s, sh[i])) return 1;
    return 0;
}

/* an empty second field in /etc/shadow means login without a password (readable by root only) */
static int shadow(emit_fn emit)
{
    char real[PATH_MAX], d[LINE_MAX_LEN], line[512];
    sys_path("/etc/shadow", real, sizeof real);
    TRACE("fopen(\"%s\")", real);
    FILE *f = fopen(real, "r");
    if (!f) return errno == EACCES ? -1 : 0;
    while (fgets(line, sizeof line, f)) {
        char *p = line, *name = strsep(&p, ":"), *pass = p ? strsep(&p, ":") : NULL;
        if (!pass || *pass) continue;
        snprintf(d, sizeof d, T("empty password: login without a password. fix: usermod -L %s", "비밀번호가 비어 있어 비밀번호 없이 로그인 가능. fix: usermod -L %s"), name);
        emit("HIGH", "users", name, d);
    }
    fclose(f);
    return 1;
}

int tool_users(int argc, char **argv, emit_fn emit)
{
    (void)argc; (void)argv;
    struct passwd *pw;
    int total = 0, normal = 0;
    char d[LINE_MAX_LEN], real[PATH_MAX];
    TRACE("getpwent() loop");
    pw_open();
    while ((pw = pw_next())) {
        total++;
        if (pw->pw_uid >= 1000 && pw->pw_uid < 60000) normal++;
        if (pw->pw_uid == 0 && strcmp(pw->pw_name, "root")) {
            snprintf(d, sizeof d, T("non-root account with UID 0 (hidden root), shell %s. fix: usermod -L %s", "root가 아닌 UID 0 계정 (숨은 root), 쉘 %s. fix: usermod -L %s"),
                     pw->pw_shell, pw->pw_name);
            emit("HIGH", "users", pw->pw_name, d);
        } else if (pw->pw_uid > 0 && pw->pw_uid < 1000 && login_shell(pw->pw_shell)) {
            snprintf(d, sizeof d, T("system account (uid %u) has login shell %s. fix: usermod -L %s", "시스템 계정(uid %u)이 로그인 쉘 %s 사용. fix: usermod -L %s"),
                     (unsigned)pw->pw_uid, pw->pw_shell, pw->pw_name);
            emit("MEDIUM", "users", pw->pw_name, d);
        }
        struct stat st;
        if (pw->pw_dir[0] == '/' && stat(sys_path(pw->pw_dir, real, sizeof real), &st) == 0 &&
            S_ISDIR(st.st_mode) && (st.st_mode & S_IWOTH) && !(st.st_mode & S_ISVTX)) {
            snprintf(d, sizeof d, T("home directory %s is world-writable. fix: chmod o-w %s", "홈 디렉터리 %s가 world-writable. fix: chmod o-w %s"), pw->pw_dir, pw->pw_dir);
            emit("MEDIUM", "users", pw->pw_name, d);
        }
    }
    pw_close();
    int sh = shadow(emit);
    snprintf(d, sizeof d, T("%d accounts (%d regular)%s", "계정 %d개 (일반 계정 %d개)%s"), total, normal,
             sh < 0 ? T(", empty-password check needs root (run with sudo)", ", 빈 비밀번호 검사는 root만 가능 (sudo로 실행)") : "");
    emit("INFO", "users", sys_root_set() ? "HAETAE_ROOT/etc/passwd" : "/etc/passwd", d);
    return 0;
}
