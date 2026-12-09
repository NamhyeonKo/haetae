/* http.c — --serve: minimal HTTP/JSON API for the React dashboard, which it also serves. Binds 127.0.0.1 by default.
 * One thread per connection (pthread_create+detach). There is one tool runner and one LLM helper, so a mutex serialises them.
 * (socket/bind/listen/accept) */
#include "haetae.h"
#include "trap.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <json-c/json.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_BODY 8192

static pthread_mutex_t run_mu = PTHREAD_MUTEX_INITIALIZER;

static void respond(int fd, int code, const char *body)
{
    const char *st = code == 200 ? "OK" : code == 400 ? "Bad Request" : code == 404 ? "Not Found" :
                     code == 403 ? "Forbidden" : code == 415 ? "Unsupported Media Type" :
                     code == 409 ? "Conflict" : code == 413 ? "Payload Too Large" : "Internal Server Error";
    dprintf(fd, "HTTP/1.1 %d %s\r\nContent-Type: application/json; charset=utf-8\r\n"
                "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
            code, st, strlen(body), body);
}

static void respond_json(int fd, int code, json_object *o)
{
    respond(fd, code, json_object_to_json_string_ext(o, JSON_C_TO_STRING_NOSLASHESCAPE));
    json_object_put(o);
}

static void respond_err(int fd, int code, const char *msg)
{
    json_object *o = json_object_new_object();
    json_object_object_add(o, "error", json_object_new_string(msg));
    respond_json(fd, code, o);
}

/* SIGALRM (tool and LLM timeouts) is only unblocked while running; other threads keep it blocked */
static void run_lock(void)
{
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    TRACE("pthread_mutex_lock(run_mu)");
    pthread_mutex_lock(&run_mu);
    pthread_sigmask(SIG_UNBLOCK, &s, NULL);
}

static void run_unlock(void)
{
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    pthread_sigmask(SIG_BLOCK, &s, NULL);
    pthread_mutex_unlock(&run_mu);
}

static json_object *findings_json(const struct finding_list *fl)
{
    json_object *arr = json_object_new_array();
    for (int r = 0; r < 4; r++)
        for (int i = 0; i < fl->n; i++) {
            if (level_rank(fl->v[i]) != r) continue;
            char buf[LINE_MAX_LEN], *f[4];
            split_finding(fl->v[i], buf, sizeof buf, f);
            json_object *o = json_object_new_object();
            json_object_object_add(o, "level", json_object_new_string(f[0]));
            json_object_object_add(o, "tool", json_object_new_string(f[1]));
            json_object_object_add(o, "target", json_object_new_string(f[2]));
            json_object_object_add(o, "desc", json_object_new_string(f[3]));
            json_object_array_add(arr, o);
        }
    return arr;
}

/* the AI analysis in progress (one at a time). The UI re-reads the session file to follow progress */
static pthread_mutex_t state_mu = PTHREAD_MUTEX_INITIALIZER;
static char running[48];

static int is_running(const char *id)
{
    pthread_mutex_lock(&state_mu);
    int r = running[0] && (!id || !strcmp(running, id));
    pthread_mutex_unlock(&state_mu);
    return r;
}

static void api_status(int fd)
{
    char host[256] = "unknown";
    gethostname(host, sizeof host - 1);
    const char *key = getenv("OPENAI_API_KEY");
    json_object *o = json_object_new_object();
    json_object_object_add(o, "host", json_object_new_string(host));
    json_object_object_add(o, "version", json_object_new_string(HAETAE_VERSION));
    json_object_object_add(o, "lang", json_object_new_string(g_ko ? "ko" : "en"));
    json_object_object_add(o, "ai", json_object_new_boolean(key && *key));
    json_object_object_add(o, "demo_root", sys_root_set() ? json_object_new_string(getenv("HAETAE_ROOT")) : NULL);
    pthread_mutex_lock(&state_mu);
    json_object_object_add(o, "running", running[0] ? json_object_new_string(running) : NULL);
    pthread_mutex_unlock(&state_mu);
    respond_json(fd, 200, o);
}

static void api_tools(int fd)
{
    json_object *arr = json_object_new_array();
    for (const struct tool_def *t = tool_list(); t->name; t++) {
        json_object *o = json_object_new_object();
        json_object_object_add(o, "name", json_object_new_string(t->name));
        json_object_object_add(o, "help", json_object_new_string(TOOL_HELP(t)));
        json_object_object_add(o, "arg", t->arg ? json_object_new_string(t->arg) : NULL);
        json_object_object_add(o, "noargs", json_object_new_boolean(t->fn && !t->arg));
        json_object_object_add(o, "local", json_object_new_boolean(!t->fn));
        json_object_array_add(arr, o);
    }
    respond_json(fd, 200, arr);
}

static void api_sessions(int fd) { respond_json(fd, 200, chat_list_json(50)); }

static void api_session(int fd, const char *id)
{
    if (!chat_valid_id(id)) { respond_err(fd, 400, "invalid session id"); return; }
    json_object *arr = chat_read_json(id);
    if (!arr) { respond_err(fd, 404, "no such session"); return; }
    json_object *o = json_object_new_object();
    json_object_object_add(o, "id", json_object_new_string(id));
    json_object_object_add(o, "running", json_object_new_boolean(is_running(id)));
    json_object_object_add(o, "entries", arr);
    respond_json(fd, 200, o);
}

static void api_reports(int fd)
{
    char dir[PATH_MAX];
    snprintf(dir, sizeof dir, "%s/reports", haetae_dir());
    json_object *arr = json_object_new_array();
    TRACE("opendir(\"%s\")", dir);
    DIR *d = opendir(dir);
    struct dirent *e;
    while (d && (e = readdir(d))) {
        size_t n = strlen(e->d_name);
        if (e->d_name[0] == '.' || n < 6 || strcmp(e->d_name + n - 5, ".json")) continue;
        char p[PATH_MAX];
        snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
        json_object *r = json_object_from_file(p), *v, *ai, *item = json_object_new_object();
        if (!r) { json_object_put(item); continue; }
        static const char *keys[] = { "id", "created", "question" };
        for (int k = 0; k < 3; k++)
            json_object_object_add(item, keys[k], json_object_object_get_ex(r, keys[k], &v) ? json_object_get(v) : NULL);
        json_object_object_add(item, "risk", json_object_object_get_ex(r, "ai", &ai) && ai &&
                               json_object_object_get_ex(ai, "risk", &v) ? json_object_get(v) : NULL);
        json_object_object_add(item, "findings", json_object_new_int(
            json_object_object_get_ex(r, "findings", &v) ? (int)json_object_array_length(v) : 0));
        json_object_array_add(arr, item);
        json_object_put(r);
    }
    if (d) closedir(d);
    respond_json(fd, 200, arr);
}

static void api_report(int fd, const char *id)
{
    if (!*id || strlen(id) > 40 || strspn(id, "0123456789-") != strlen(id)) {
        respond_err(fd, 400, "invalid report id");
        return;
    }
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/reports/%s.json", haetae_dir(), id);
    json_object *r = json_object_from_file(p);
    if (!r) { respond_err(fd, 404, "no such report"); return; }
    respond_json(fd, 200, r);
}

static const char *opt_str(json_object *req, const char *k)
{
    json_object *v;
    return json_object_object_get_ex(req, k, &v) && json_object_is_type(v, json_type_string) ? json_object_get_string(v) : NULL;
}

/* open a session (id) or create one. Fails if another process is writing it */
static int open_chat(struct chat *c, const char *sid, char *err, size_t errsz)
{
    if (sid) return chat_load(c, sid, err, errsz);
    chat_init(c);
    if (chat_create(c) < 0) { snprintf(err, errsz, T("cannot create session: %s", "세션 생성 실패: %s"), strerror(errno)); return -1; }
    return 0;
}

static void api_run(int fd, json_object *req)
{
    json_object *a = NULL;
    char *argv[7] = { 0 }, err[300], call[256];
    int argc = 0;
    const char *name = opt_str(req, "tool"), *sid = opt_str(req, "session");
    if (!name) { respond_err(fd, 400, "tool required"); return; }
    if (json_object_object_get_ex(req, "args", &a)) {
        if (!json_object_is_type(a, json_type_array)) { respond_err(fd, 400, "args must be an array"); return; }
        if (json_object_array_length(a) > 6) { respond_err(fd, 400, "too many args"); return; }
        for (size_t i = 0; i < json_object_array_length(a); i++) {
            json_object *arg = json_object_array_get_idx(a, i);
            if (!json_object_is_type(arg, json_type_string)) { respond_err(fd, 400, "args must contain strings"); return; }
            argv[argc++] = (char *)json_object_get_string(arg);
        }
    }
    if (sid && is_running(sid)) { respond_err(fd, 409, T("an AI analysis is running in this session", "이 세션에서 AI 분석이 진행 중입니다")); return; }
    struct chat c;
    chat_init(&c);
    if (sid && chat_load(&c, sid, err, sizeof err) < 0) { respond_err(fd, 409, err); return; }
    if (tool_validate(name, argc, argv, 1, sid ? &c : NULL, err, sizeof err) < 0) {
        log_event("BLOCKED", "http run %s (%s)", name, err);
        chat_close(&c);
        respond_err(fd, 400, err);
        return;
    }
    if (!sid && chat_create(&c) < 0) { respond_err(fd, 500, T("cannot create session", "세션 생성 실패")); return; }   /* new session only after validation */
    snprintf(call, sizeof call, "%s", name);
    for (int i = 0; i < argc; i++) { size_t L = strlen(call); snprintf(call + L, sizeof call - L, " %s", argv[i]); }
    log_event("CMD", "http run %s", call);
    struct tool_req r = { .argc = argc };
    snprintf(r.name, sizeof r.name, "%s", name);
    for (int i = 0; i < argc && i < 3; i++) r.argv[i] = argv[i];
    struct finding_list fl = { 0 };
    if (!tool_find(name)->fn) {
        local_tool(&c, name, argc, argv, &fl);        /* filter, count: session results only */
    } else {
        run_lock();
        run_tools_parallel(&r, 1, &fl);
        run_unlock();
    }
    chat_add(&c, chat_tool_entry("user", call, 0, NULL, r.ms, &fl));
    json_object *o = json_object_new_object();
    json_object_object_add(o, "session", json_object_new_string(c.id));
    chat_close(&c);
    json_object_object_add(o, "call", json_object_new_string(call));
    json_object_object_add(o, "ms", json_object_new_int64(r.ms));
    json_object_object_add(o, "findings", findings_json(&fl));
    fl_free(&fl);
    respond_json(fd, 200, o);
}

struct ask_job { struct chat c; char *question; int think; };

static void *ask_thread(void *arg)
{
    struct ask_job *j = arg;
    struct analysis a = { 0 };
    char id[48], path[PATH_MAX];
    a.question = j->question;
    run_lock();
    g_think = j->think;                           /* only changed under run_mu, so safe */
    int rc = harness_ask(&j->c, j->question, &a);
    if (rc >= 0) {
        json_object *entry = json_object_new_object();
        if (report_save(&a, id, sizeof id, path, sizeof path) == 0) {
            json_object_object_add(entry, "type", json_object_new_string("report"));
            json_object_object_add(entry, "id", json_object_new_string(id));
        } else {
            json_object_object_add(entry, "type", json_object_new_string("error"));
            json_object_object_add(entry, "text", json_object_new_string(T("Could not save the report.", "보고서를 저장하지 못했습니다.")));
            json_object_object_add(entry, "fallback", json_object_new_boolean(0));
        }
        chat_add(&j->c, entry);
    }
    g_think = 0;
    run_unlock();
    analysis_free(&a);                            /* also frees question */
    chat_close(&j->c);
    free(j);
    pthread_mutex_lock(&state_mu);
    running[0] = '\0';
    pthread_mutex_unlock(&state_mu);
    return NULL;
}

/* Asynchronous: returns the session id at once and a worker thread analyses. The UI polls GET /api/sessions/<id> */
static void api_ask(int fd, json_object *req)
{
    const char *q = opt_str(req, "question"), *sid = opt_str(req, "session");
    json_object *t;
    char err[300];
    snprintf(err, sizeof err, "%s", T("Could not prepare the analysis.", "분석 작업을 준비하지 못했습니다."));
    int code = 500;
    if (!q || !*q) { respond_err(fd, 400, "question required"); return; }
    pthread_mutex_lock(&state_mu);
    if (running[0]) { pthread_mutex_unlock(&state_mu); respond_err(fd, 409, T("another AI analysis is running", "다른 AI 분석이 진행 중입니다")); return; }
    snprintf(running, sizeof running, "pending");
    pthread_mutex_unlock(&state_mu);

    struct ask_job *j = calloc(1, sizeof *j);
    if (!j) goto failed;
    chat_init(&j->c);
    j->question = strdup(q);
    if (!j->question) goto failed;
    if (open_chat(&j->c, sid, err, sizeof err) < 0) {
        if (sid) code = 409;
        goto failed;
    }
    j->think = json_object_object_get_ex(req, "think", &t) && json_object_get_boolean(t);
    pthread_mutex_lock(&state_mu);
    snprintf(running, sizeof running, "%s", j->c.id);
    pthread_mutex_unlock(&state_mu);
    log_event("ASK", "http %s", q);

    json_object *o = json_object_new_object();
    json_object_object_add(o, "session", json_object_new_string(j->c.id));
    sigset_t blk, old;
    sigemptyset(&blk);
    sigaddset(&blk, SIGINT);
    sigaddset(&blk, SIGALRM);
    pthread_sigmask(SIG_BLOCK, &blk, &old);
    pthread_t th;
    TRACE("pthread_create(ask) ; pthread_detach");
    int status = pthread_create(&th, NULL, ask_thread, j);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (status != 0) {
        json_object_put(o);
        snprintf(err, sizeof err, "%s", T("Could not start the analysis.", "분석 작업을 시작하지 못했습니다."));
        goto failed;
    }
    pthread_detach(th);
    respond_json(fd, 200, o);
    return;

failed:
    if (j) {
        chat_close(&j->c);
        free(j->question);
        free(j);
    }
    pthread_mutex_lock(&state_mu);
    running[0] = '\0';
    pthread_mutex_unlock(&state_mu);
    respond_err(fd, code, err);
}

/* ---------- honeypot (dashboard polls: stats 2 s, session list 2 s, selected session 1 s) ---------- */
static json_object *sum_json(const struct trap_sum *s)
{
    json_object *o = json_object_new_object();
    json_object_object_add(o, "id", json_object_new_string(s->id));
    json_object_object_add(o, "ip", json_object_new_string(s->ip));
    json_object_object_add(o, "mode", json_object_new_string(s->mode));
    json_object_object_add(o, "intent", s->intent[0] ? json_object_new_string(s->intent) : NULL);
    json_object_object_add(o, "start", json_object_new_int64(s->start));
    json_object_object_add(o, "last", json_object_new_int64(s->last));
    json_object_object_add(o, "cmds", json_object_new_int(s->cmds));
    json_object_object_add(o, "bait", json_object_new_int(s->bait));
    json_object_object_add(o, "bait_account_attempts", json_object_new_int(s->bait_account_attempts));
    json_object_object_add(o, "ai", json_object_new_int(s->ai));
    json_object_object_add(o, "probe", json_object_new_boolean(s->probe));
    json_object_object_add(o, "gap_ms", json_object_new_int((int)s->gap_ms));
    json_object_object_add(o, "gap_sd", json_object_new_int((int)s->gap_sd));
    json_object_object_add(o, "tarpit_ms", json_object_new_int64(s->tarpit_ms));
    json_object_object_add(o, "active", json_object_new_boolean(s->active));
    json_object_object_add(o, "auth", json_object_new_string(s->auth));
    return o;
}

static void api_trap_sessions(int fd)
{
    struct trap_sum *v;
    int n = trap_summaries(&v, 24 * 30);
    if (n < 0) { respond_err(fd, 500, T("Could not read the honeypot session list.", "허니팟 세션 목록을 읽지 못했습니다.")); return; }
    json_object *arr = json_object_new_array();
    for (int i = 0; i < n && i < 200; i++) json_object_array_add(arr, sum_json(&v[i]));
    free(v);
    respond_json(fd, 200, arr);
}

static void api_trap_session(int fd, const char *id)
{
    json_object *ev = trap_events(id);
    if (!ev) {
        if (errno == EINVAL) respond_err(fd, 400, T("Invalid honeypot session ID.", "잘못된 허니팟 세션 ID입니다."));
        else if (errno == ENOENT) respond_err(fd, 404, T("No such honeypot session.", "해당 허니팟 세션이 없습니다."));
        else respond_err(fd, 500, T("Could not read honeypot events.", "허니팟 이벤트를 읽지 못했습니다."));
        return;
    }
    respond_json(fd, 200, ev);
}

/* daemon shared memory if it runs, otherwise computed from the session files */
static void api_trap_stats(int fd)
{
    struct trap_stats st;
    int daemon = trap_stats_read(&st) == 0;
    if (!daemon) {
        struct trap_sum *v;
        char today[16];
        time_t t = time(NULL);
        struct tm tm;
        int n = trap_summaries(&v, 24 * 30);
        if (n < 0) { respond_err(fd, 500, T("Could not read honeypot statistics.", "허니팟 통계를 읽지 못했습니다.")); return; }
        localtime_r(&t, &tm);
        strftime(today, sizeof today, "%Y%m%d", &tm);
        memset(&st, 0, sizeof st);
        for (int i = 0; i < n; i++) {
            char d[16];
            time_t s0 = (time_t)v[i].start;
            localtime_r(&s0, &tm);
            strftime(d, sizeof d, "%Y%m%d", &tm);
            st.total++;
            st.today += !strcmp(d, today);
            st.active += v[i].active;
            st.bait_account_attempts += v[i].bait_account_attempts;
            st.ai_suspect += v[i].ai >= TRAP_AI_SUSPECT;
            st.cmds += v[i].cmds;
        }
        free(v);
    }
    json_object *o = json_object_new_object();
    json_object_object_add(o, "daemon", json_object_new_boolean(daemon));
    json_object_object_add(o, "active", json_object_new_int(st.active));
    json_object_object_add(o, "today", json_object_new_int(st.today));
    json_object_object_add(o, "total", json_object_new_int(st.total));
    json_object_object_add(o, "cmds", json_object_new_int(st.cmds));
    json_object_object_add(o, "bait_account_attempts", json_object_new_int(st.bait_account_attempts));
    json_object_object_add(o, "ai_suspect", json_object_new_int(st.ai_suspect));
    respond_json(fd, 200, o);
}

/* Serve the built dashboard (frontend/dist or $HAETAE_WEB) on the same port → demo without Node */
static void serve_static(int fd, char *path)
{
    path[strcspn(path, "?#")] = '\0';
    if (!strcmp(path, "/")) path = "/index.html";
    if (strstr(path, "..")) { respond_err(fd, 400, "bad path"); return; }
    const char *dir = getenv("HAETAE_WEB");
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s%s", dir && *dir ? dir : "frontend/dist", path);
    size_t n;
    char *data = read_file(p, 8 << 20, &n);
    if (!data) { respond_err(fd, 404, strcmp(path, "/index.html") ? "not found" : T("dashboard not built (cd frontend && npm run build)", "대시보드 빌드 없음 (cd frontend && npm run build)")); return; }
    const char *ext = strrchr(path, '.');
    const char *type = !ext ? "application/octet-stream" : !strcmp(ext, ".html") ? "text/html; charset=utf-8" :
                       !strcmp(ext, ".js") ? "text/javascript" : !strcmp(ext, ".css") ? "text/css" :
                       !strcmp(ext, ".svg") ? "image/svg+xml" : "application/octet-stream";
    dprintf(fd, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", type, n);
    for (size_t off = 0; off < n;) {
        ssize_t k = write(fd, data + off, n - off);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        off += (size_t)k;
    }
    free(data);
}

static void handle(int fd)
{
    char buf[MAX_BODY + 8192];
    size_t len = 0;
    char *hdr_end = NULL;
    while (len < sizeof buf - 1 && !hdr_end) {
        ssize_t k = read(fd, buf + len, sizeof buf - 1 - len);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return;
        len += (size_t)k;
        buf[len] = '\0';
        hdr_end = strstr(buf, "\r\n\r\n");
    }
    if (!hdr_end) { respond_err(fd, 413, "headers too large"); return; }
    char method[8], path[256];
    if (sscanf(buf, "%7s %255s", method, path) != 2) { respond_err(fd, 400, "bad request"); return; }
    *hdr_end = '\0';                                       /* keep header search out of the body */
    long clen = 0;
    const char *host = "", *ctype = "";
    for (char *h = strstr(buf, "\r\n"); h; h = strstr(h + 2, "\r\n")) {
        if (!strncasecmp(h + 2, "Content-Length:", 15)) clen = strtol(h + 17, NULL, 10);
        else if (!strncasecmp(h + 2, "Host:", 5)) host = h + 7 + strspn(h + 7, " ");
        else if (!strncasecmp(h + 2, "Content-Type:", 13)) ctype = h + 15 + strspn(h + 15, " ");
    }
    /* Block DNS rebinding: Host must be an IP address or localhost (an attacker's domain name is refused) */
    size_t hl = strcspn(host, ":\r");
    if (!hl || !((hl == 9 && !strncasecmp(host, "localhost", 9)) || strspn(host, "0123456789.") == hl || host[0] == '[')) {
        respond_err(fd, 403, "forbidden host");
        return;
    }
    /* Block CSRF: cross-site form or text/plain POSTs need no preflight, so only JSON is accepted */
    if (!strcmp(method, "POST") && strncasecmp(ctype, "application/json", 16)) {
        respond_err(fd, 415, "Content-Type: application/json required");
        return;
    }
    *hdr_end = '\r';
    if (clen < 0 || clen > MAX_BODY) { respond_err(fd, 413, "body too large (max 8KB)"); return; }
    char *body = hdr_end + 4;
    while ((long)(len - (size_t)(body - buf)) < clen) {
        ssize_t k = read(fd, buf + len, sizeof buf - 1 - len);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return;
        len += (size_t)k;
    }
    body[clen] = '\0';
    TRACE("http %s %s", method, path);

    if (!strcmp(method, "GET") && !strcmp(path, "/api/status")) api_status(fd);
    else if (!strcmp(method, "GET") && !strcmp(path, "/api/tools")) api_tools(fd);
    else if (!strcmp(method, "GET") && !strcmp(path, "/api/sessions")) api_sessions(fd);
    else if (!strcmp(method, "GET") && !strncmp(path, "/api/sessions/", 14)) api_session(fd, path + 14);
    else if (!strcmp(method, "GET") && !strcmp(path, "/api/reports")) api_reports(fd);
    else if (!strcmp(method, "GET") && !strcmp(path, "/api/trap/stats")) api_trap_stats(fd);
    else if (!strcmp(method, "GET") && !strcmp(path, "/api/trap/sessions")) api_trap_sessions(fd);
    else if (!strcmp(method, "GET") && !strncmp(path, "/api/trap/sessions/", 19)) api_trap_session(fd, path + 19);
    else if (!strcmp(method, "GET") && !strncmp(path, "/api/reports/", 13)) api_report(fd, path + 13);
    else if (!strcmp(method, "POST") && (!strcmp(path, "/api/run") || !strcmp(path, "/api/ask"))) {
        json_object *req = json_tokener_parse(body);
        if (!req || !json_object_is_type(req, json_type_object)) respond_err(fd, 400, "invalid JSON");
        else if (path[5] == 'r') api_run(fd, req);
        else api_ask(fd, req);
        json_object_put(req);
    } else if (!strcmp(method, "GET") && strncmp(path, "/api/", 5)) serve_static(fd, path);
    else respond_err(fd, 404, "not found");
}

static void *conn_thread(void *arg)
{
    int fd = (int)(intptr_t)arg;
    handle(fd);
    close(fd);
    return NULL;
}

int http_serve(int port)
{
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    /* 127.0.0.1 by default. HAETAE_BIND=0.0.0.0 only to reach it from the host browser in Docker */
    const char *bind_ip = getenv("HAETAE_BIND");
    if (!bind_ip || !*bind_ip) bind_ip = "127.0.0.1";
    if (inet_pton(AF_INET, bind_ip, &a.sin_addr) != 1) {
        fprintf(stderr, "haetae: invalid HAETAE_BIND: %s\n", bind_ip);
        return 1;
    }
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) < 0 || listen(s, 16) < 0) {
        perror("haetae: serve");
        return 1;
    }
    sigset_t alrm, both;
    sigemptyset(&alrm);
    sigaddset(&alrm, SIGALRM);
    both = alrm;
    sigaddset(&both, SIGINT);
    pthread_sigmask(SIG_BLOCK, &alrm, NULL);     /* the main thread only takes SIGINT */
    printf(T("haetae --serve: http://%s:%d  (Ctrl+C to stop)\n", "haetae --serve: http://%s:%d  (Ctrl+C 종료)\n"), bind_ip, port);
    if (strcmp(bind_ip, "127.0.0.1"))
        printf(T("Warning: listening on %s without authentication. Use only on a trusted network.\n",
                 "주의: %s에 열려 있습니다. 인증이 없으므로 신뢰하는 네트워크에서만 사용하세요.\n"), bind_ip);
    fflush(stdout);
    while (!g_cancel) {
        int c = accept(s, NULL, NULL);
        if (c < 0) { if (errno != EINTR) perror("haetae: accept"); continue; }
        sigset_t old;
        pthread_t th;
        pthread_sigmask(SIG_BLOCK, &both, &old);   /* worker threads start with SIGINT and SIGALRM blocked */
        TRACE("pthread_create(conn) ; pthread_detach");
        if (pthread_create(&th, NULL, conn_thread, (void *)(intptr_t)c) == 0) pthread_detach(th);
        else close(c);
        pthread_sigmask(SIG_SETMASK, &old, NULL);
    }
    puts(T("\nhaetae --serve stopped", "\nhaetae --serve 종료"));
    close(s);
    return 0;
}
