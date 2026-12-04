/* suid — finds SUID/SGID files; anything outside the known-good list is a risk */
#include "haetae.h"

#include <string.h>
#include <time.h>

static emit_fn E;

static const char *known[] = {
    "/usr/bin/passwd", "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/mount", "/usr/bin/umount",
    "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/newgrp", "/usr/bin/gpasswd", "/usr/bin/pkexec",
    "/usr/bin/fusermount", "/usr/bin/fusermount3", "/usr/bin/at", "/usr/bin/crontab",
    "/usr/bin/chage", "/usr/bin/expiry", "/usr/bin/ssh-agent", "/usr/bin/wall", "/usr/bin/write",
    "/usr/bin/bsd-write", "/usr/bin/dotlockfile", "/usr/bin/ntfs-3g", "/usr/bin/sudoedit",
    "/usr/sbin/unix_chkpwd", "/usr/sbin/pam_extrausers_chkpwd", "/usr/sbin/pppd",
    "/usr/lib/openssh/ssh-keysign", "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
    "/usr/lib/policykit-1/polkit-agent-helper-1", "/usr/libexec/polkit-agent-helper-1",
    "/usr/lib/snapd/snap-confine", "/usr/lib/x86_64-linux-gnu/utempter/utempter",
    "/usr/lib/aarch64-linux-gnu/utempter/utempter", NULL,
};

static int is_known(const char *p)
{
    for (int i = 0; known[i]; i++) if (!strcmp(known[i], p)) return 1;
    return 0;
}

static void check(const char *p, const struct stat *st, void *ctx)
{
    (void)ctx;
    mode_t m = st->st_mode;
    if (!S_ISREG(m) || !(m & (S_ISUID | S_ISGID))) return;
    char when[32], d[LINE_MAX_LEN];
    struct tm tm;
    localtime_r(&st->st_mtime, &tm);
    TRACE("strftime(mtime of \"%s\")", p);
    strftime(when, sizeof when, "%Y-%m-%d %H:%M", &tm);

    const char *base = strrchr(p, '/') + 1, *level, *why;
    int tmp = !strncmp(p, "/tmp/", 5) || !strncmp(p, "/var/tmp/", 9) ||
              !strncmp(p, "/dev/shm/", 9) || !strncmp(p, "/home/", 6);
    if (is_known(p)) { level = "INFO"; why = T("known-good SUID", "알려진 정상 SUID"); }
    else if (tmp) { level = "HIGH"; why = T("SUID in a temp or home folder (possible privilege-escalation backdoor)", "임시/홈 폴더의 SUID (권한 상승 백도어 의심)"); }
    else if (st->st_uid == 0 && (m & S_ISUID)) { level = "HIGH"; why = T("root-owned SUID not on the known list", "목록 밖 root 소유 SUID"); }
    else if (base[0] == '.') { level = "HIGH"; why = T("SUID on a hidden file (possible backdoor)", "숨김 파일에 SUID (백도어 의심)"); }
    else { level = "MEDIUM"; why = T("SUID/SGID not on the known list", "목록 밖 SUID/SGID"); }

    int n = snprintf(d, sizeof d, T("%s: %s%s mode %04o, owner %s, modified %s", "%s: %s%s 모드 %04o, 소유자 %s, 수정 %s"), why,
                     m & S_ISUID ? "SUID" : "", m & S_ISGID ? " SGID" : "",
                     m & 07777, uid_name(st->st_uid), when);
    if (*level != 'I' && n > 0 && n < (int)sizeof d)
        snprintf(d + n, sizeof d - n, ". fix: chmod %04o %s", m & 0777, p);
    E(level, "suid", p, d);
}

int tool_suid(int argc, char **argv, emit_fn emit)
{
    (void)argc;
    E = emit;
    return walk_tree(argv[0], check, NULL);
}
