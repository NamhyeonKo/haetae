/* cpu — CPU-heavy processes. Reads /proc/<pid>/stat twice, 0.5 s apart, to compute usage.
 * Coin miners are the most common way compromised servers are monetised. */
#include "haetae.h"

#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAXP 4096

struct pc { int pid; unsigned long long t0, t1; };

static unsigned long long cpu_ticks(int pid)
{
    char p[64], buf[1024];
    snprintf(p, sizeof p, "/proc/%d/stat", pid);
    FILE *f = fopen(p, "r");
    if (!f) return 0;
    char *ok = fgets(buf, sizeof buf, f);
    fclose(f);
    char *r = ok ? strrchr(buf, ')') : NULL;               /* comm may contain spaces and parentheses */
    unsigned long long ut = 0, st = 0;
    if (r) sscanf(r + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu", &ut, &st);
    return ut + st;
}

static int sample(struct pc *v)
{
    int n = 0;
    DIR *d = opendir("/proc");
    struct dirent *e;
    while (d && (e = readdir(d)) && n < MAXP) {
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        v[n].pid = atoi(e->d_name);
        v[n].t0 = cpu_ticks(v[n].pid);
        n++;
    }
    if (d) closedir(d);
    return n;
}

static int is_miner(const char *comm)
{
    static const char *m[] = { "xmrig", "kdevtmpfsi", "kinsing", "minerd", "cpuminer", "xmr", "nanominer", "t-rex", NULL };
    for (int i = 0; m[i]; i++) if (strstr(comm, m[i])) return 1;
    return 0;
}

static int by_cpu(const void *a, const void *b)
{
    const struct pc *x = a, *y = b;
    unsigned long long dx = x->t1 - x->t0, dy = y->t1 - y->t0;
    return dx < dy ? 1 : dx > dy ? -1 : 0;
}

int tool_cpu(int argc, char **argv, emit_fn emit)
{
    (void)argc; (void)argv;
    static struct pc v[MAXP];
    long hz = sysconf(_SC_CLK_TCK);
    TRACE("opendir(\"/proc\") ; fopen(/proc/*/stat) x2, 0.5s apart");
    int n = sample(v);
    usleep(500000);
    for (int i = 0; i < n; i++) {
        v[i].t1 = cpu_ticks(v[i].pid);
        if (v[i].t1 < v[i].t0) v[i].t1 = v[i].t0;           /* process exited in between */
    }
    qsort(v, n, sizeof v[0], by_cpu);
    char d[LINE_MAX_LEN], p[64], comm[64], exe[PATH_MAX], target[32];
    for (int i = 0; i < n && i < 5; i++) {
        double pct = (v[i].t1 - v[i].t0) * 100.0 / (hz * 0.5);
        if (pct < 1.0) break;
        snprintf(p, sizeof p, "/proc/%d/comm", v[i].pid);
        FILE *f = fopen(p, "r");
        snprintf(comm, sizeof comm, "?");
        if (f) { if (fgets(comm, sizeof comm, f)) comm[strcspn(comm, "\n")] = '\0'; fclose(f); }
        snprintf(p, sizeof p, "/proc/%d/exe", v[i].pid);
        ssize_t k = readlink(p, exe, sizeof exe - 1);
        exe[k > 0 ? k : 0] = '\0';
        int bad = is_miner(comm) || strstr(exe, " (deleted)") || in_tmp_dir(exe);
        const char *level = pct >= 80 && bad ? "HIGH" : pct >= 80 ? "MEDIUM" : "INFO";
        snprintf(d, sizeof d, "%sCPU %.0f%%: %s (pid %d, %s)", *level == 'H' ? T("possible coin miner. ", "코인 채굴기 의심. ") : "",
                 pct, comm, v[i].pid, *exe ? exe : T("permission denied", "권한 없음"));
        if (*level == 'H') { size_t L = strlen(d); snprintf(d + L, sizeof d - L, ". fix: kill %d", v[i].pid); }
        snprintf(target, sizeof target, "pid %d", v[i].pid);
        emit(level, "cpu", target, d);
    }
    char load[64] = "?";
    FILE *f = fopen("/proc/loadavg", "r");
    if (f) { if (fgets(load, sizeof load, f)) load[strcspn(load, "\n")] = '\0'; fclose(f); }
    snprintf(d, sizeof d, T("%d processes, %ld cores, loadavg %s", "프로세스 %d개, 코어 %ld개, loadavg %s"), n, sysconf(_SC_NPROCESSORS_ONLN), load);
    emit("INFO", "cpu", "-", d);
    return 0;
}
