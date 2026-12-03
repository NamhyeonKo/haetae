/* report.c — 세션 로그(레코드 락)와 JSON 보고서(mkstemp → write → fsync → rename) */
#include "haetae.h"

#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

void analysis_free(struct analysis *s)
{
    free(s->question);
    fl_free(&s->findings);
    for (int i = 0; i < s->nsteps; i++) free(s->steps[i]);
    for (int i = 0; i < s->nfix; i++) free(s->fixes[i]);
    free(s->summary);
    free(s->answer);
    json_object_put(s->exception);
    memset(s, 0, sizeof *s);
}

void analysis_add_step(struct analysis *s, const char *call, int blocked)
{
    if (s->nsteps == MAX_ANALYSIS_STEPS) return;
    s->blocked[s->nsteps] = blocked;
    s->steps[s->nsteps++] = strdup(call);
}

/* <ISO시각>\t<종류>\t<내용>. CLI와 --serve가 같은 파일에 쓰므로 fcntl 쓰기 락 */
void log_event(const char *kind, const char *fmt, ...)
{
    char path[PATH_MAX], ts[40], msg[1024], line[1200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    for (char *p = msg; *p; p++) if (*p == '\n' || *p == '\t') *p = ' ';
    now_iso(ts, sizeof ts);
    int len = snprintf(line, sizeof line, "%s\t%s\t%s\n", ts, kind, msg);
    if (len >= (int)sizeof line) { len = sizeof line - 1; line[len - 1] = '\n'; }

    snprintf(path, sizeof path, "%s/session.log", haetae_dir());
    TRACE("open(\"%s\", O_WRONLY|O_APPEND|O_CREAT, 0600)", path);
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd < 0) return;
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    TRACE("fcntl(%d, F_SETLKW, F_WRLCK)", fd);
    while (fcntl(fd, F_SETLKW, &fl) < 0 && errno == EINTR) {}
    write_all(fd, line, (size_t)len);
    fl.l_type = F_UNLCK;
    fcntl(fd, F_SETLK, &fl);
    close(fd);
}

static json_object *finding_json(const char *line)
{
    char buf[LINE_MAX_LEN], *f[4];
    split_finding(line, buf, sizeof buf, f);
    json_object *o = json_object_new_object();
    json_object_object_add(o, "level", json_object_new_string(f[0]));
    json_object_object_add(o, "tool", json_object_new_string(f[1]));
    json_object_object_add(o, "target", json_object_new_string(f[2]));
    json_object_object_add(o, "desc", json_object_new_string(f[3]));
    return o;
}

int save_private_json(const char *dir, const char *path, json_object *doc)
{
    char tmp[PATH_MAX];
    int size = snprintf(tmp, sizeof tmp, "%s/.tmp-XXXXXX", dir);
    if (size < 0 || (size_t)size >= sizeof tmp) { errno = ENAMETOOLONG; return -1; }
    const char *txt = json_object_to_json_string_ext(doc, JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_NOSLASHESCAPE);
    TRACE("mkstemp(\"%s\")", tmp);
    int fd = mkstemp(tmp);
    if (fd < 0) return -1;
    TRACE("write(%d, %zu bytes) / fsync(%d)", fd, strlen(txt), fd);
    int rc = write_all(fd, txt, strlen(txt)) < 0 || write_all(fd, "\n", 1) < 0 || fsync(fd) < 0 ? -1 : 0;
    int error = errno;
    if (close(fd) < 0 && rc == 0) { rc = -1; error = errno; }
    if (rc == 0) {
        TRACE("chmod(\"%s\", 0600) / renameat2(-> \"%s\", RENAME_NOREPLACE)", tmp, path);
        if (chmod(tmp, 0600) == 0 &&
            renameat2(AT_FDCWD, tmp, AT_FDCWD, path, RENAME_NOREPLACE) == 0)
            return 0;
        error = errno;
    }
    TRACE("unlink(\"%s\")", tmp);
    unlink(tmp);
    errno = error;
    return -1;
}

int report_save(struct analysis *s, char *id, size_t idsz, char *path, size_t pathsz)
{
    char dir[PATH_MAX], ts[40], host[256] = "unknown";
    snprintf(dir, sizeof dir, "%s/reports", haetae_dir());
    TRACE("mkdir(\"%s\", 0700)", dir);
    mkdir(dir, 0700);

    TRACE("time(NULL)");
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    char base[32];
    TRACE("strftime(\"%%Y%%m%%d-%%H%%M%%S\")");
    strftime(base, sizeof base, "%Y%m%d-%H%M%S", &tm);
    TRACE("gethostname()");
    gethostname(host, sizeof host - 1);
    struct passwd *pw = getpwuid(getuid());
    now_iso(ts, sizeof ts);

    json_object *o = json_object_new_object(), *arr;
    json_object_object_add(o, "host", json_object_new_string(host));
    json_object_object_add(o, "user", json_object_new_string(pw ? pw->pw_name : "?"));
    json_object_object_add(o, "created", json_object_new_string(ts));
    json_object_object_add(o, "question", s->question ? json_object_new_string(s->question) : NULL);
    json_object_object_add(o, "session", s->session[0] ? json_object_new_string(s->session) : NULL);
    arr = json_object_new_array();
    for (int i = 0; i < s->nsteps; i++) {
        json_object *st1 = json_object_new_object();
        json_object_object_add(st1, "call", json_object_new_string(s->steps[i]));
        json_object_object_add(st1, "blocked", json_object_new_boolean(s->blocked[i]));
        json_object_array_add(arr, st1);
    }
    json_object_object_add(o, "steps", arr);
    arr = json_object_new_array();
    for (int r = 0; r < 4; r++)
        for (int i = 0; i < s->findings.n; i++)
            if (level_rank(s->findings.v[i]) == r)
                json_object_array_add(arr, finding_json(s->findings.v[i]));
    json_object_object_add(o, "findings", arr);
    if (s->answer) {
        json_object *ai = json_object_new_object();
        json_object_object_add(ai, "risk", json_object_new_string(s->risk));
        json_object_object_add(ai, "summary", json_object_new_string(s->summary ? s->summary : ""));
        json_object_object_add(ai, "answer", json_object_new_string(s->answer));
        arr = json_object_new_array();
        for (int i = 0; i < s->nfix; i++) json_object_array_add(arr, json_object_new_string(s->fixes[i]));
        json_object_object_add(ai, "fixes", arr);
        json_object_object_add(o, "ai", ai);
    } else {
        json_object_object_add(o, "ai", NULL);
    }
    json_object *cost = json_object_new_object();
    json_object_object_add(cost, "in_tokens", json_object_new_int64(s->in_tok));
    json_object_object_add(cost, "out_tokens", json_object_new_int64(s->out_tok));
    json_object_object_add(cost, "usd", json_object_new_double(llm_cost(s->in_tok, s->out_tok)));
    json_object_object_add(o, "cost", cost);
    if (s->exception) json_object_object_add(o, "exception", json_object_get(s->exception));
    int rc = -1;
    for (int k = 1; k < 100; ++k) {
        if (k == 1) snprintf(id, idsz, "%s", base);
        else snprintf(id, idsz, "%s-%d", base, k);
        int len = snprintf(path, pathsz, "%s/%s.json", dir, id);
        if (len < 0 || (size_t)len >= pathsz) { errno = ENAMETOOLONG; break; }
        json_object_object_add(o, "id", json_object_new_string(id));
        rc = save_private_json(dir, path, o);
        if (rc == 0 || errno != EEXIST) break;
    }
    if (rc < 0) fprintf(stderr, "haetae: report save: %s\n", strerror(errno));
    json_object_put(o);
    return rc;
}
