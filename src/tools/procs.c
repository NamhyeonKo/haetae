/* procs — binaries deleted after start, processes running from temp folders */
#include "haetae.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>

static void cmdline(const char *pid, char *out, size_t n)
{
    char p[64];
    snprintf(p, sizeof p, "/proc/%s/cmdline", pid);
    int fd = open(p, O_RDONLY);
    ssize_t k = fd >= 0 ? read(fd, out, n - 1) : -1;
    if (fd >= 0) close(fd);
    if (k < 0) k = 0;
    out[k] = '\0';
    for (ssize_t i = 0; i < k; i++) if (!out[i]) out[i] = ' ';
}

int tool_procs(int argc, char **argv, emit_fn emit)
{
    (void)argc; (void)argv;
    TRACE("opendir(\"/proc\")");
    DIR *d = opendir("/proc");
    if (!d) return -1;
    struct dirent *e;
    int skipped = 0, total = 0;
    while ((e = readdir(d))) {
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        char p[64], exe[PATH_MAX], cmd[200], desc[LINE_MAX_LEN], target[32];
        snprintf(p, sizeof p, "/proc/%s/exe", e->d_name);
        total++;
        TRACE("readlink(\"%s\")", p);
        ssize_t n = readlink(p, exe, sizeof exe - 1);
        if (n < 0) { if (errno == EACCES || errno == EPERM) skipped++; continue; }
        exe[n] = '\0';
        int deleted = n > 10 && !strcmp(exe + n - 10, " (deleted)");
        int tmp = !strncmp(exe, "/tmp/", 5) || !strncmp(exe, "/var/tmp/", 9) || !strncmp(exe, "/dev/shm/", 9);
        if (!deleted && !tmp) continue;

        struct stat st;
        snprintf(p, sizeof p, "/proc/%s", e->d_name);
        TRACE("stat(\"%s\")", p);
        const char *owner = stat(p, &st) == 0 ? uid_name(st.st_uid) : "?";
        cmdline(e->d_name, cmd, sizeof cmd);
        snprintf(target, sizeof target, "pid %s", e->d_name);
        if (deleted) {
            snprintf(desc, sizeof desc, T("running binary was deleted: %s, command line \"%s\", owner %s. fix: kill %s",
                                          "실행 중인 바이너리가 삭제됨: %s, 명령줄 \"%s\", 소유자 %s. fix: kill %s"),
                     exe, cmd, owner, e->d_name);
            emit("HIGH", "procs", target, desc);
        }
        if (tmp) {
            snprintf(desc, sizeof desc, T("running from a temp folder: %s, command line \"%s\", owner %s. fix: kill %s",
                                          "임시 폴더에서 실행: %s, 명령줄 \"%s\", 소유자 %s. fix: kill %s"),
                     exe, cmd, owner, e->d_name);
            emit("HIGH", "procs", target, desc);
        }
    }
    closedir(d);
    char s[128];
    if (!skipped) snprintf(s, sizeof s, T("checked %d processes", "프로세스 %d개 점검"), total);
    else snprintf(s, sizeof s, T("of %d processes, %d skipped for lack of permission (run with sudo for a full check)",
                                 "프로세스 %d개 중 권한 없어 건너뛴 %d개 (sudo로 전체 점검)"), total, skipped);
    emit("INFO", "procs", "-", s);
    return 0;
}
