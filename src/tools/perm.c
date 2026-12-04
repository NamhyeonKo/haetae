/* perm — finds world-writable files and directories (opendir/readdir/lstat via walk_tree) */
#include "haetae.h"

static emit_fn E;

static void check(const char *p, const struct stat *st, void *ctx)
{
    (void)ctx;
    mode_t m = st->st_mode;
    char d[LINE_MAX_LEN];
    const char *s777 = (m & 0777) == 0777 ? " (777)" : "";
    if (S_ISREG(m) && (m & S_IWOTH)) {
        int exe = m & (S_IXUSR | S_IXGRP | S_IXOTH);
        snprintf(d, sizeof d, T("%s world-writable%s, mode %04o, owner %s. fix: chmod o-w %s", "%s world-writable%s, 모드 %04o, 소유자 %s. fix: chmod o-w %s"),
                 exe ? T("executable file is", "실행 파일이") : T("file is", "파일이"), s777, m & 07777, uid_name(st->st_uid), p);
        E(exe ? "HIGH" : "MEDIUM", "perm", p, d);
    } else if (S_ISDIR(m) && (m & S_IWOTH) && !(m & S_ISVTX)) {
        snprintf(d, sizeof d, T("directory is world-writable (no sticky bit)%s, mode %04o, owner %s. fix: chmod o-w %s",
                                "디렉터리가 world-writable (sticky 없음)%s, 모드 %04o, 소유자 %s. fix: chmod o-w %s"),
                 s777, m & 07777, uid_name(st->st_uid), p);
        E("MEDIUM", "perm", p, d);
    }
}

int tool_perm(int argc, char **argv, emit_fn emit)
{
    (void)argc;
    E = emit;
    return walk_tree(argv[0], check, NULL);
}
