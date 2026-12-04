/* conns — established TCP connections. Detects reverse shells and C2 traffic.
 * Risky when a shell or interpreter holds a socket connected outward, or for backdoor ports and binaries in temp folders. */
#include "haetae.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int is_shell(const char *comm)
{
    static const char *s[] = { "sh", "bash", "dash", "zsh", "ksh", "nc", "ncat", "netcat", "socat",
                               "python", "python3", "perl", "php", "ruby", "telnet", NULL };
    for (int i = 0; s[i]; i++) if (!strcmp(comm, s[i])) return 1;
    return !strncmp(comm, "python3.", 8);
}

int tool_conns(int argc, char **argv, emit_fn emit)
{
    (void)argc; (void)argv;
    static const unsigned backdoor[] = { 4444, 1337, 31337, 6666, 6667, 6668, 6669, 12345, 0 };
    struct sockent *v;
    int n = net_read(&v), est = 0, local = 0;
    for (int i = 0; i < n; i++) {
        struct sockent *s = &v[i];
        if (s->st != 0x01) continue;                          /* ESTABLISHED */
        est++;
        int inbound = 0;                                      /* connection into one of our LISTEN ports? */
        for (int k = 0; k < n; k++)
            if (v[k].st == 0x0A && v[k].lport == s->lport && v[k].v6 == s->v6) inbound = 1;
        char comm[64], exe[256], d[LINE_MAX_LEN], target[96];
        int pid = net_owner(s->inode, comm, sizeof comm, exe, sizeof exe);
        if (pid && pid == getppid()) { local++; continue; }    /* Haetae's own connections (web requests etc.) */
        int bd = 0;
        for (const unsigned *p = backdoor; *p; p++) bd |= *p == s->rport || *p == s->lport;
        int badexe = strstr(exe, " (deleted)") || in_tmp_dir(exe);
        const char *level = "INFO", *why = "";
        if (bd) { level = "HIGH"; why = T("connection on a backdoor port. ", "백도어 포트 연결. "); }
        else if (pid && is_shell(comm) && !inbound && !s->rloop) { level = "HIGH"; why = T("shell or interpreter connected outward (possible reverse shell). ", "쉘·인터프리터가 외부로 연결됨 (리버스 쉘 의심). "); }
        else if (badexe) { level = "HIGH"; why = T("a deleted or temp-folder executable is communicating. ", "삭제됐거나 임시폴더의 실행파일이 통신 중. "); }
        else if (pid && is_shell(comm) && !inbound) { level = "MEDIUM"; why = T("shell or interpreter holds a socket. ", "쉘·인터프리터가 소켓 연결 보유. "); }
        else if (s->rloop) { local++; continue; }             /* ordinary local connections are only counted */
        int k = snprintf(d, sizeof d, "%s%s %s:%u → %s:%u, uid %u(%s)", why, inbound ? T("inbound", "들어온 연결") : T("outbound", "나가는 연결"),
                         s->lip, s->lport, s->rip, s->rport, s->uid, uid_name(s->uid));
        if (pid && k > 0 && k < (int)sizeof d)
            k += snprintf(d + k, sizeof d - k, T(", process %s(pid %d, %s)", ", 프로세스 %s(pid %d, %s)"), comm, pid, exe);
        if (pid && *level == 'H' && k > 0 && k < (int)sizeof d)
            snprintf(d + k, sizeof d - k, ". fix: kill %d", pid);
        snprintf(target, sizeof target, "%s:%u", s->rip, s->rport);
        emit(level, "conns", target, d);
    }
    free(v);
    char d[128];
    snprintf(d, sizeof d, T("%d established (%d ordinary local connections omitted)", "ESTABLISHED %d개 (평범한 로컬 연결 %d개는 생략)"), est, local);
    emit("INFO", "conns", "-", d);
    return 0;
}
