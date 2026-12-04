/* hash — file integrity against a baseline. Files are read with mmap and hashed with 64-bit FNV-1a (not a cryptographic hash).
 * Baseline: ~/.haetae/baseline_<path hash>.db, with an fcntl record lock on a separate .lock file.
 * Saved via mkstemp → write → fsync → rename. */
#include "haetae.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct ent { char *path; uint64_t h; long long size; unsigned mode; int seen; };
struct ents { struct ent *v; int n, cap; };

static uint64_t file_hash(const char *p, const struct stat *st)
{
    uint64_t h = FNV_OFFSET;
    TRACE("open(\"%s\")", p);
    int fd = open(p, O_RDONLY);
    if (fd < 0) return 0;
    if (st->st_size > 0) {
        TRACE("mmap(%lld bytes, PROT_READ) ; munmap", (long long)st->st_size);
        void *m = mmap(NULL, (size_t)st->st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (m != MAP_FAILED) {
            h = fnv1a(m, (size_t)st->st_size, h);
            munmap(m, (size_t)st->st_size);
        }
    }
    close(fd);
    return h;
}

static void add(struct ents *e, const char *path, uint64_t h, long long size, unsigned mode)
{
    if (e->n == e->cap) {
        int cap = e->cap ? e->cap * 2 : 256;
        struct ent *v = realloc(e->v, cap * sizeof *v);
        if (!v) return;
        e->v = v;
        e->cap = cap;
    }
    e->v[e->n++] = (struct ent){ strdup(path), h, size, mode, 0 };
}

static void collect(const char *p, const struct stat *st, void *ctx)
{
    if (S_ISREG(st->st_mode) && !strpbrk(p, "\t\n"))
        add(ctx, p, file_hash(p, st), (long long)st->st_size, st->st_mode & 07777);
}

static int by_path(const void *a, const void *b)
{
    return strcmp(((const struct ent *)a)->path, ((const struct ent *)b)->path);
}

static void free_ents(struct ents *e)
{
    for (int i = 0; i < e->n; i++) free(e->v[i].path);
    free(e->v);
}

static int lock_file(const char *db, int type)
{
    char lp[PATH_MAX];
    snprintf(lp, sizeof lp, "%s.lock", db);
    int fd = open(lp, O_RDWR | O_CREAT, 0600);
    if (fd < 0) return -1;
    struct flock fl = { .l_type = (short)type, .l_whence = SEEK_SET };
    TRACE("fcntl(\"%s\", F_SETLKW, %s)", lp, type == F_WRLCK ? "F_WRLCK" : "F_RDLCK");
    while (fcntl(fd, F_SETLKW, &fl) < 0 && errno == EINTR) {}
    return fd;      /* closing it releases the lock */
}

static int do_init(const char *dir, const char *db, emit_fn emit)
{
    struct ents e = { 0 };
    char tmp[PATH_MAX], d[LINE_MAX_LEN];
    if (walk_tree(dir, collect, &e) < 0) { free_ents(&e); return -1; }
    int lk = lock_file(db, F_WRLCK);
    snprintf(tmp, sizeof tmp, "%s.XXXXXX", db);
    TRACE("mkstemp(\"%s\")", tmp);
    int fd = mkstemp(tmp), ok = fd >= 0;
    for (int i = 0; ok && i < e.n; i++) {
        char line[PATH_MAX + 64];
        int n = snprintf(line, sizeof line, "%016llx\t%lld\t%o\t%s\n", (unsigned long long)e.v[i].h,
                         e.v[i].size, e.v[i].mode, e.v[i].path);
        ok = n < (int)sizeof line && write_all(fd, line, (size_t)n) == 0;
    }
    TRACE("fsync ; rename(-> \"%s\")", db);
    if (fd >= 0) { ok = ok && fsync(fd) == 0; close(fd); }
    int err = errno;
    if (ok && rename(tmp, db) == 0) {
        snprintf(d, sizeof d, T("baseline saved: %d files → %s", "기준선 저장: 파일 %d개 → %s"), e.n, db);
        emit("INFO", "hash", dir, d);
    } else {
        if (fd >= 0) unlink(tmp);
        ok = 0;
    }
    if (lk >= 0) close(lk);
    free_ents(&e);
    errno = err;
    return ok ? 0 : -1;
}

static int do_check(const char *dir, const char *db, emit_fn emit)
{
    struct ents base = { 0 }, now = { 0 };
    char d[LINE_MAX_LEN], line[PATH_MAX + 64];
    int lk = lock_file(db, F_RDLCK);
    FILE *f = fopen(db, "r");
    if (!f) {
        if (lk >= 0) close(lk);
        emit("INFO", "hash", dir, T("no baseline: run /hash init <dir> first", "기준선 없음: 먼저 /hash init <dir> 실행"));
        return 0;
    }
    while (fgets(line, sizeof line, f)) {
        unsigned long long h;
        long long size;
        unsigned mode;
        int off = 0;
        line[strcspn(line, "\n")] = '\0';
        if (sscanf(line, "%llx\t%lld\t%o\t%n", &h, &size, &mode, &off) == 3 && off)
            add(&base, line + off, h, size, mode);
    }
    fclose(f);
    if (lk >= 0) close(lk);
    qsort(base.v, base.n, sizeof *base.v, by_path);

    if (walk_tree(dir, collect, &now) < 0) { free_ents(&base); free_ents(&now); return -1; }
    int changes = 0;
    for (int i = 0; i < now.n; i++) {
        struct ent *n = &now.v[i], key = { .path = n->path };
        struct ent *o = bsearch(&key, base.v, base.n, sizeof *base.v, by_path);
        if (!o) { emit("LOW", "hash", n->path, T("new file since the baseline", "기준선 이후 새로 생긴 파일")); changes++; continue; }
        o->seen = 1;
        if (!(o->mode & S_ISUID) && (n->mode & S_ISUID)) {
            snprintf(d, sizeof d, T("SUID bit added (%04o → %04o). fix: chmod %04o %s", "SUID 비트 추가됨 (%04o → %04o). fix: chmod %04o %s"), o->mode, n->mode, n->mode & 0777, n->path);
            emit("HIGH", "hash", n->path, d);
            changes++;
        } else if (o->h != n->h) {
            snprintf(d, sizeof d, T("content changed (size %lld → %lld)", "내용 변경 (크기 %lld → %lld)"), o->size, n->size);
            emit("MEDIUM", "hash", n->path, d);
            changes++;
        } else if (o->mode != n->mode) {
            snprintf(d, sizeof d, T("permissions changed %04o → %04o", "권한 변경 %04o → %04o"), o->mode, n->mode);
            emit("LOW", "hash", n->path, d);
            changes++;
        }
    }
    for (int i = 0; i < base.n; i++)
        if (!base.v[i].seen) { emit("LOW", "hash", base.v[i].path, T("deleted since the baseline", "기준선 이후 삭제됨")); changes++; }
    snprintf(d, sizeof d, T("compared %d files, %d changes", "파일 %d개 비교, 변경 %d건"), now.n, changes);
    emit("INFO", "hash", dir, d);
    free_ents(&base);
    free_ents(&now);
    return 0;
}

int tool_hash(int argc, char **argv, emit_fn emit)
{
    char rp[PATH_MAX], db[PATH_MAX];
    if (argc != 2 || !realpath(argv[1], rp)) return -1;
    snprintf(db, sizeof db, "%s/baseline_%016llx.db", haetae_dir(),
             (unsigned long long)fnv1a(rp, strlen(rp), FNV_OFFSET));
    return !strcmp(argv[0], "init") ? do_init(rp, db, emit) : do_check(rp, db, emit);
}
