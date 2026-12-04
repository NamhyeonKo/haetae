/* recent — timeline of files changed in the last N hours (incident response basics: "what changed when").
 * A large gap between mtime (content change) and ctime (metadata change, which users cannot set back) suggests timestamp tampering. */
#include "haetae.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define KEEP 2000
#define SHOW 40

struct hit { char path[PATH_MAX]; time_t when; mode_t mode; int tamper; };
static struct hit *hits;
static int nhit, total;
static time_t cutoff;
static size_t root_len;           /* HAETAE_ROOT prefix length (stripped for display) */
static const char *own;           /* skip Haetae's own records (~/.haetae) */

static void collect(const char *p, const struct stat *st, void *ctx)
{
    (void)ctx;
    if (!S_ISREG(st->st_mode) || !strncmp(p, own, strlen(own)) ||
        strstr(p, "/node_modules/") || strstr(p, "/.git/") ||                 /* Haetae records, package and repo files are noise */
        strstr(p, "/dev/shm/sem.haetae_") || strstr(p, "/dev/shm/haetae_")) return;  /* Haetae's own semaphores and shared memory */
    time_t when = st->st_mtime > st->st_ctime ? st->st_mtime : st->st_ctime;
    if (when < cutoff) return;
    total++;
    if (nhit == KEEP) return;
    struct hit *h = &hits[nhit++];
    snprintf(h->path, sizeof h->path, "%s", p + root_len);
    h->when = when;
    h->mode = st->st_mode;
    /* Installed package files have an old mtime (build time) and a recent ctime (install time) → not suspicious on its own.
     * Times set by hand, like touch -d '2023-03-01 04:00', have zero seconds and nanoseconds → only then suspect tampering */
    h->tamper = st->st_ctime - st->st_mtime > 86400 && st->st_ctime >= cutoff &&
                st->st_mtime % 60 == 0 && st->st_mtim.tv_nsec == 0;
}

static int newest(const void *a, const void *b)
{
    const struct hit *x = a, *y = b;
    return x->when < y->when ? 1 : x->when > y->when ? -1 : 0;
}

static const char *level_of(const struct hit *h)
{
    int exe = h->mode & (S_IXUSR | S_IXGRP | S_IXOTH);
    if (in_tmp_dir(h->path) && exe) return "HIGH";
    if (h->tamper) return "MEDIUM";
    if (!strncmp(h->path, "/etc/", 5) || strstr(h->path, "/bin/") || strstr(h->path, "/sbin/") ||
        !strncmp(h->path, "/lib", 4) || !strncmp(h->path, "/usr/lib", 8)) return "MEDIUM";
    if (!strncmp(h->path, "/root/", 6) || !strncmp(h->path, "/home/", 6)) return "LOW";
    return "INFO";
}

int tool_recent(int argc, char **argv, emit_fn emit)
{
    static const char *def[] = { "/etc", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
                                 "/root", "/home", "/tmp", "/var/tmp", "/dev/shm", "/opt", NULL };
    int hours = argc >= 1 ? atoi(argv[0]) : 24;
    char real[PATH_MAX], d[LINE_MAX_LEN], t[32];
    TRACE("time()");
    cutoff = time(NULL) - hours * 3600L;
    hits = malloc(KEEP * sizeof *hits);
    if (!hits) return -1;
    nhit = total = 0;
    own = haetae_dir();
    const char *r = getenv("HAETAE_ROOT");
    root_len = 0;
    if (argc >= 2) {
        walk_tree(argv[1], collect, NULL);
    } else {
        if (r && *r && realpath(r, real)) root_len = strlen(real);
        for (int i = 0; def[i]; i++) {
            char b[PATH_MAX];
            walk_tree(sys_path(def[i], b, sizeof b), collect, NULL);
        }
    }
    qsort(hits, nhit, sizeof *hits, newest);
    int shown = 0;
    for (int i = 0; i < nhit && shown < SHOW; i++) {
        const char *lv = level_of(&hits[i]);
        fmt_time(hits[i].when, t, sizeof t);
        snprintf(d, sizeof d, T("changed %s%s%s", "%s 변경%s%s"), t,
                 hits[i].tamper ? T(" (old content time but recent metadata: possible timestamp tampering)", " (내용 수정시각은 오래됐는데 메타데이터만 최근: 시각 조작 의심)") : "",
                 *lv == 'H' ? T(" (executable in a temp folder)", " (임시폴더의 실행 파일)") : "");
        emit(lv, "recent", hits[i].path, d);
        shown++;
    }
    snprintf(d, sizeof d, T("last %d hours: %d files changed%s", "최근 %d시간 안에 바뀐 파일 %d개%s"), hours, total,
             total > shown ? T(" (newest shown first, list truncated)", " (최신순 일부만 표시)") : "");
    emit("INFO", "recent", argc >= 2 ? argv[1] : "-", d);
    free(hits);
    return 0;
}
