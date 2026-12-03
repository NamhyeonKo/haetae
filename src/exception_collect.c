/* Read an immutable observation of each supported source without following symlinks. */
#include "haetae.h"
#include "exception.h"

#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_mode == b->st_mode && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static int open_parent(const char *root, const char *path, char leaf[NAME_MAX + 1])
{
    char path_copy[PATH_MAX];
    if (strlen(path) >= sizeof path_copy) { errno = ENAMETOOLONG; return -1; }
    strcpy(path_copy, path);

    TRACE("open(\"%s\", evidence root)", root);
    int parent = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (parent < 0) {
        if (errno == ENOENT) errno = ESTALE;
        return -1;
    }
    char *save = NULL, *part = strtok_r(path_copy, "/", &save);
    while (part && strcmp(part, "..")) {
        char *next = strtok_r(NULL, "/", &save);
        if (!next) break;
        TRACE("openat(%d, \"%s\", O_DIRECTORY|O_NOFOLLOW)", parent, part);
        int dir = openat(parent, part, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (dir < 0) {
            int error = errno;
            close(parent);
            errno = error;
            return -1;
        }
        close(parent);
        parent = dir;
        part = next;
    }
    if (!part || !strcmp(part, "..") || !strcmp(part, ".") || strlen(part) > NAME_MAX) {
        close(parent);
        errno = EINVAL;
        return -1;
    }
    strcpy(leaf, part);
    return parent;
}

int exception_read(const char *root, const char *path, size_t limit, char **text)
{
    *text = NULL;
    char part[NAME_MAX + 1];
    int parent = open_parent(root, path, part);
    if (parent < 0) return errno == ENOENT ? EX_INPUT_MISSING : EX_INPUT_ERROR;

    struct stat before, after, linked;
    int fd = -1, result = EX_INPUT_ERROR, error = EINVAL;
    char *buf = NULL;
    TRACE("fstatat(%d, \"%s\", AT_SYMLINK_NOFOLLOW)", parent, part);
    if (fstatat(parent, part, &linked, AT_SYMLINK_NOFOLLOW) < 0) {
        error = errno;
        if (error == ENOENT) result = EX_INPUT_MISSING;
        goto done;
    }
    if (!S_ISREG(linked.st_mode)) goto done;
    TRACE("openat(%d, \"%s\", O_RDONLY|O_NOFOLLOW|O_NONBLOCK)", parent, part);
    fd = openat(parent, part, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        error = errno;
        goto done;
    }
    TRACE("fstat(%d)", fd);
    if (fstat(fd, &before) < 0) { error = errno; goto done; }
    error = ESTALE;
    if (!same_file(&linked, &before)) goto done;
    error = EFBIG;
    if (before.st_size < 0 || (uintmax_t)before.st_size > limit) goto done;
    buf = malloc(limit + 1);
    if (!buf) { error = errno; goto done; }

    size_t len = 0;
    TRACE("read(%d, bounded)", fd);
    while (len <= limit) {
        ssize_t n = read(fd, buf + len, limit + 1 - len);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { error = errno; goto done; }
        if (n == 0) break;
        len += (size_t)n;
    }
    if (len > limit) goto done;
    error = ESTALE;
    /* Resolve from the root again, so renaming a parent cannot leave a stale path validated. */
    int fresh = open_parent(root, path, part);
    if (fresh < 0) goto done;
    TRACE("fstat(%d) / fstatat(%d, \"%s\", AT_SYMLINK_NOFOLLOW)", fd, fresh, part);
    int matched = fstat(fd, &after) == 0 && fstatat(fresh, part, &linked, AT_SYMLINK_NOFOLLOW) == 0;
    close(fresh);
    if (!matched ||
        (uintmax_t)before.st_size != len || !same_file(&before, &after) || !same_file(&after, &linked))
        goto done;
    error = EINVAL;
    if (memchr(buf, '\0', len)) goto done;
    buf[len] = '\0';
    *text = buf;
    buf = NULL;
    result = EX_INPUT_OK;

done:
    if (fd >= 0) close(fd);
    close(parent);
    free(buf);
    errno = result == EX_INPUT_OK ? 0 : error;
    return result;
}

int exception_identity(const char *account, struct exception_identity *id)
{
    char root[PATH_MAX], *contents = NULL;
    TRACE("getenv(HAETAE_ROOT) / realpath(evidence root)");
    const char *demo_root = getenv("HAETAE_ROOT");
    if (demo_root && strlen(demo_root) >= sizeof root - 1) return -1;
    if (!realpath(sys_path("/", root, sizeof root), id->root)) return -1;
    TRACE("gethostname()");
    if (gethostname(id->host, sizeof id->host) < 0) return -1;

    if (exception_read(id->root, "/etc/passwd", 256 * 1024, &contents) != EX_INPUT_OK)
        return -1;
    FILE *db = fmemopen(contents, strlen(contents), "r");
    if (!db) { free(contents); return -1; }
    int matches = 0;
    struct passwd *pw;
    TRACE("fgetpwent(local passwd snapshot)");
    while ((pw = fgetpwent(db))) {
        if (strcmp(account, pw->pw_name)) continue;
        matches++;
        if (pw->pw_dir[0] != '/' || strlen(pw->pw_dir) >= sizeof id->home - 32 ||
            strpbrk(pw->pw_dir, "\r\n\t") || !strcmp(pw->pw_dir, "/")) {
            matches = -1;
            break;
        }
        strcpy(id->home, pw->pw_dir);
        id->uid = pw->pw_uid;
    }
    int ok = matches == 1 && !ferror(db);
    fclose(db);
    free(contents);
    if (!ok) return -1;
    snprintf(id->account, sizeof id->account, "%s", account);
    return 0;
}

int exception_source_path(const struct exception_identity *id, enum exception_source source,
                          char *out, size_t size)
{
    int n = source == EX_SUDO ? snprintf(out, size, "%s", EXCEPTION_SUDO_PATH) :
            snprintf(out, size, "%s/.ssh/%s", id->home,
                     source == EX_SSH_KEYS ? "authorized_keys" : "authorized_keys2");
    return n >= 0 && (size_t)n < size ? 0 : -1;
}

void exception_input_error(struct exception_snapshot *out, enum exception_source source,
                           int line, const char *message)
{
    out->input[source] = EX_INPUT_ERROR;
    if (out->error[source][0]) return;
    out->error_line[source] = line;
    snprintf(out->error[source], sizeof out->error[source], "%s", message);
}

int exception_read_source(const struct exception_identity *id, enum exception_source source,
                          struct exception_snapshot *out, char **text)
{
    char path[PATH_MAX];
    if (exception_source_path(id, source, path, sizeof path) < 0) {
        exception_input_error(out, source, 0, "파일 경로 길이 초과");
        return EX_INPUT_ERROR;
    }
    int status = exception_read(id->root, path, 256 * 1024, text);
    out->input[source] = status;
    if (status == EX_INPUT_ERROR) exception_input_error(out, source, 0, strerror(errno));
    return status;
}

int exception_has_item(const struct exception_snapshot *s, const struct exception_item *item)
{
    for (size_t i = 0; i < s->count; i++)
        if (s->items[i].source == item->source && !strcmp(s->items[i].fingerprint, item->fingerprint))
            return 1;
    return 0;
}

int exception_add_item(struct exception_snapshot *out, const struct exception_item *item)
{
    if (exception_has_item(out, item)) return 0;
    if (out->count == EXCEPTION_ITEMS_MAX) {
        exception_input_error(out, item->source, item->line, "수집 가능한 권한 항목 수 초과");
        return -1;
    }
    out->items[out->count++] = *item;
    return 0;
}
