/* recent — 최근 N시간 안에 바뀐 파일 타임라인 (사고 조사의 기본: "언제 무엇이 바뀌었나").
 * mtime(내용 변경)과 ctime(메타데이터 변경, 사용자가 되돌릴 수 없음)이 크게 다르면 시각 조작을 의심한다. */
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
static size_t root_len;           /* HAETAE_ROOT 접두사 길이 (보여줄 때 뗀다) */
static const char *own;           /* 해태 자신의 기록(~/.haetae)은 제외 */

static void collect(const char *p, const struct stat *st, void *ctx)
{
    (void)ctx;
    if (!S_ISREG(st->st_mode) || !strncmp(p, own, strlen(own)) ||
        strstr(p, "/node_modules/") || strstr(p, "/.git/") ||                 /* 해태 기록, 패키지·저장소 파일은 잡음 */
        strstr(p, "/dev/shm/sem.haetae_") || strstr(p, "/dev/shm/haetae_")) return;  /* 해태 자신의 세마포어·공유메모리 */
    time_t when = st->st_mtime > st->st_ctime ? st->st_mtime : st->st_ctime;
    if (when < cutoff) return;
    total++;
    if (nhit == KEEP) return;
    struct hit *h = &hits[nhit++];
    snprintf(h->path, sizeof h->path, "%s", p + root_len);
    h->when = when;
    h->mode = st->st_mode;
    /* 패키지 설치 파일은 원래 mtime(빌드 시각)이 옛날이고 ctime(설치 시각)만 최근이다 → 그것만으로는 의심하지 않는다.
     * touch -d '2023-03-01 04:00' 처럼 사람이 맞춘 시각은 초·나노초가 0 → 그때만 시각 조작 의심 */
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
        snprintf(d, sizeof d, "%s 변경%s%s", t,
                 hits[i].tamper ? " (내용 수정시각은 오래됐는데 메타데이터만 최근: 시각 조작 의심)" : "",
                 *lv == 'H' ? " (임시폴더의 실행 파일)" : "");
        emit(lv, "recent", hits[i].path, d);
        shown++;
    }
    snprintf(d, sizeof d, "최근 %d시간 안에 바뀐 파일 %d개%s", hours, total,
             total > shown ? " (최신순 일부만 표시)" : "");
    emit("INFO", "recent", argc >= 2 ? argv[1] : "-", d);
    free(hits);
    return 0;
}
