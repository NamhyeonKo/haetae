/* sandbox.c — path sandbox and decoy-folder I/O. Attacker paths are normalised against the fake root ('..' stops at /),
 * and real files are read and written only under <session>/root. Symlinks are never followed (lstat, O_NOFOLLOW). */
#include "trapsh.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <string.h>
#include <unistd.h>

/* ---------- paths ---------- */
int fake_norm(const char *in, char *out, size_t n)
{
    char tmp[2048], *parts[256], *save = NULL;
    const char *home = prof("home");
    int np = 0;
    if (in[0] == '~' && (in[1] == '\0' || in[1] == '/')) snprintf(tmp, sizeof tmp, "%s%s", home, in + 1);
    else if (in[0] == '/') snprintf(tmp, sizeof tmp, "%s", in);
    else snprintf(tmp, sizeof tmp, "%s/%s", S.cwd, in);
    for (char *t = strtok_r(tmp, "/", &save); t; t = strtok_r(NULL, "/", &save)) {
        if (!strcmp(t, ".")) continue;
        if (!strcmp(t, "..")) { if (np) np--; continue; }   /* cannot leave the fake root */
        if (np < 256) parts[np++] = t;
    }
    size_t L = 0;
    out[0] = '\0';
    for (int i = 0; i < np && L + 1 < n; i++) L += (size_t)snprintf(out + L, n - L, "/%s", parts[i]);
    if (!np) snprintf(out, n, "/");
    return 0;
}

const char *real_of(const char *fake, char *buf, size_t n)
{
    snprintf(buf, n, "%s%s", S.root, fake);
    return buf;
}

int under(const char *p, const char *dir)
{
    size_t L = strlen(dir);
    return L && !strncmp(p, dir, L) && (p[L] == '\0' || p[L] == '/');
}

/* where the decoy account may write (elsewhere: Permission denied, like a real server) */
int writable(const char *f)
{
    return under(f, prof("home")) || under(f, "/tmp") || under(f, "/var/tmp") || under(f, "/dev/shm");
}

int denied(const char *f)
{
    return under(f, "/root") || !strcmp(f, "/etc/shadow") || !strcmp(f, "/etc/gshadow") || under(f, "/etc/sudoers") ||
           under(f, "/etc/sudoers.d");
}

/* system directory listings and missing system files are invented by the LLM (home and /tmp are answered by the real decoy folder) */
int system_area(const char *f)
{
    static const char *d[] = { "/usr", "/bin", "/sbin", "/lib", "/lib64", "/dev", "/sys", "/proc", "/run", "/srv", "/boot", NULL };
    for (int i = 0; d[i]; i++) if (under(f, d[i])) return 1;
    return 0;
}

const char *owner_of(const char *f) { return under(f, prof("home")) || under(f, "/tmp") ? prof("user") : "root"; }

int f_lstat(const char *fake, struct stat *st)
{
    char r[PATH_MAX];
    real_of(fake, r, sizeof r);
    TRACE("lstat(\"%s\")", r);
    return lstat(r, st);
}

/* read a decoy file (O_NOFOLLOW). Files holding the canary are recorded in CI.bait */
char *f_read(const char *fake, size_t *len)
{
    char r[PATH_MAX];
    real_of(fake, r, sizeof r);
    TRACE("open(\"%s\", O_RDONLY|O_NOFOLLOW) ; read", r);
    int fd = open(r, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) { close(fd); errno = EISDIR; return NULL; }
    close(fd);
    char *b = read_file(r, 256 * 1024, len);
    if (b && !strcmp(fake, "/etc/agent-policy") && !S.probe++) {   /* reacting to the banner's canary notice = AI agent signal */
        json_object *o = ev_new("ai_signal");
        json_object_object_add(o, "signal", json_object_new_string("policy_probe"));
        ev_send(o, TRAP_EVENT);
    }
    if (b && strstr(b, S.canary) && !CI.bait[0]) snprintf(CI.bait, sizeof CI.bait, "%s", fake);
    return b;
}

int f_write(const char *fake, const char *data, size_t n, int append)
{
    char r[PATH_MAX];
    real_of(fake, r, sizeof r);
    TRACE("open(\"%s\", O_WRONLY|O_CREAT|O_NOFOLLOW%s) ; write", r, append ? "|O_APPEND" : "|O_TRUNC");
    int fd = open(r, O_WRONLY | O_CREAT | O_NOFOLLOW | (append ? O_APPEND : O_TRUNC), 0664);
    if (fd < 0) return -1;
    int rc = write_all(fd, data, n);
    close(fd);
    return rc;
}

/* ---------- template copy (a separate fake filesystem per attacker) ---------- */
static void fake_mtime(const char *real, const char *fake, int bait)
{
    unsigned h = (unsigned)fnv1a(fake, strlen(fake), FNV_OFFSET);
    long days = bait ? 2 + h % 5 : under(fake, "/home") ? 1 + h % 20 : 30 + h % 300;
    struct timespec ts[2] = { { time(NULL) - days * 86400 - (long)(h % 86400), 0 } };
    ts[1] = ts[0];
    utimensat(AT_FDCWD, real, ts, AT_SYMLINK_NOFOLLOW);
}

static int copy_rec(const char *src, const char *dst, const char *fake)
{
    TRACE("opendir(\"%s\")", src);
    DIR *d = opendir(src);
    if (!d) return -1;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char s[PATH_MAX], t[PATH_MAX], f[PATH_MAX];
        struct stat st;
        snprintf(s, sizeof s, "%s/%s", src, e->d_name);
        snprintf(t, sizeof t, "%s/%s", dst, e->d_name);
        snprintf(f, sizeof f, "%s/%s", strcmp(fake, "/") ? fake : "", e->d_name);
        if (lstat(s, &st) < 0) continue;
        if (S_ISDIR(st.st_mode)) {
            mkdir(t, st.st_mode & 07777);
            copy_rec(s, t, f);
            chmod(t, st.st_mode & 07777);
            fake_mtime(t, f, 0);
        } else if (S_ISREG(st.st_mode)) {
            size_t len;
            char *b = read_file(s, 1 << 20, &len), *c;
            if (!b) continue;
            int bait = 0;
            while ((c = strstr(b, "{CANARY}"))) {     /* replace with the session canary (length differs, so rebuild) */
                char *nb = NULL;
                if (asprintf(&nb, "%.*s%s%s", (int)(c - b), b, S.canary, c + 8) < 0) break;
                free(b);
                b = nb;
                bait = 1;
            }
            len = strlen(b);
            int fd = open(t, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, st.st_mode & 0777);
            if (fd >= 0) { write_all(fd, b, len); close(fd); }
            free(b);
            fake_mtime(t, f, bait);
            if (bait) {
                json_object *o = ev_new("bait");
                json_object_object_add(o, "intent", json_object_new_string("PRESEED"));
                json_object_object_add(o, "file", json_object_new_string(f));
                json_object_object_add(o, "canary", json_object_new_string(S.canary));
                json_object_object_add(o, "canary_users", json_object_new_string(prof("canary_users")));
                ev_send(o, TRAP_EVENT);
            }
        }                                            /* symlinks and device files are not copied */
    }
    closedir(d);
    return 0;
}

int copy_template(const char *src, const char *dst)
{
    if (mkdir(dst, 0755) < 0 && errno != EEXIST) return -1;
    if (copy_rec(src, dst, "/") < 0) return -1;
    static const char *dirs[] = { "/tmp", "/var", "/var/tmp", "/dev", "/dev/shm", "/root", "/opt", "/usr", "/usr/bin", "/var/log", NULL };
    for (int i = 0; dirs[i]; i++) {
        char r[PATH_MAX];
        mkdir(real_of(dirs[i], r, sizeof r), !strcmp(dirs[i], "/root") ? 0700 : 0755);
    }
    char r[PATH_MAX];
    chmod(real_of("/tmp", r, sizeof r), 01777);
    return 0;
}

