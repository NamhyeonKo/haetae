/* ports — LISTEN 포트. 백도어 포트는 HIGH, 외부 공개 비표준 포트는 MEDIUM.
 * 위험 포트는 소켓을 연 프로세스를 찾아 kill 제안까지 붙인다. */
#include "haetae.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const unsigned backdoor[] = { 4444, 1337, 31337, 6666, 6667, 6668, 6669, 12345, 0 };
static const unsigned known[] = { 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 5432,
                                  6379, 8080, 8443, 8787, 27017, 0 };

static int in_list(unsigned port, const unsigned *l)
{
    for (; *l; l++) if (*l == port) return 1;
    return 0;
}

int tool_ports(int argc, char **argv, emit_fn emit)
{
    (void)argc; (void)argv;
    struct sockent *v;
    int n = net_read(&v), shown = 0;
    for (int i = 0; i < n; i++) {
        struct sockent *s = &v[i];
        if (s->st != 0x0A) continue;                          /* LISTEN */
        const char *level = "INFO";
        if (in_list(s->lport, backdoor)) level = "HIGH";
        else if (s->any && s->lport >= 1024 && !in_list(s->lport, known)) level = "MEDIUM";
        char d[LINE_MAX_LEN], target[64], comm[64] = "", exe[256] = "";
        int pid = net_owner(s->inode, comm, sizeof comm, exe, sizeof exe);
        if (pid && pid == getppid()) level = "INFO";            /* 해태 자신 (--serve) */
        int k = snprintf(d, sizeof d, "LISTEN tcp%s %s:%u%s%s, uid %u(%s)", s->v6 ? "6" : "", s->lip,
                         s->lport, s->any ? " (외부 공개)" : s->loop ? " (로컬 전용)" : "",
                         *level == 'H' ? " 흔한 백도어 포트" : "", s->uid, uid_name(s->uid));
        if (pid && k > 0 && k < (int)sizeof d)
            k += snprintf(d + k, sizeof d - k, ", 프로세스 %s(pid %d)%s", comm, pid,
                          pid == getppid() ? " = 해태 웹 서버 자신 (점검 대상 아님)" : "");
        if (pid && *level == 'H' && k > 0 && k < (int)sizeof d)
            snprintf(d + k, sizeof d - k, ". fix: kill %d", pid);
        snprintf(target, sizeof target, "%s:%u", s->lip, s->lport);
        emit(level, "ports", target, d);
        shown++;
    }
    free(v);
    if (!shown) emit("INFO", "ports", "-", "LISTEN 포트 없음");
    return 0;
}
