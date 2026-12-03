/* chat.c — 세션 파일. Claude Code·Codex·pi와 같은 방식: 세션 1개 = 추가만 하는 JSONL 파일 1개.
 *
 *   ~/.haetae/sessions/<YYYYmmdd-HHMMSS-pid>.jsonl
 *   ~/.haetae/sessions/latest -> <마지막 세션>.jsonl   (symlink)
 *
 * 한 줄 = 이벤트 1개, seq(줄 번호)와 ts가 붙는다. 0번 줄은 헤더(type=session).
 *   user / assistant(text, think, in, out, ms) / tool(by, call, blocked, ms, findings[]) /
 *   note(하네스가 LLM에 보낸 안내) / fix / error / report / compaction(summary, first_kept)
 * 압축은 compaction 줄을 "추가"할 뿐 원본 줄은 지우지 않는다. LLM에는 요약 + first_kept 이후만 보낸다.
 * 쓰는 동안 fcntl 쓰기 락을 잡아 두 프로세스가 같은 세션을 동시에 이어 쓰지 못하게 한다. */
#include "haetae.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <limits.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_SESSION_FILE (64 * 1024 * 1024)

static const char *sessions_dir(void)
{
    static char p[PATH_MAX];
    if (!p[0]) {
        snprintf(p, sizeof p, "%s/sessions", haetae_dir());
        TRACE("mkdir(\"%s\", 0700)", p);
        mkdir(p, 0700);
    }
    return p;
}

void chat_init(struct chat *c)
{
    memset(c, 0, sizeof *c);
    c->fd = -1;
}

int chat_valid_id(const char *id)
{
    return id && *id && strlen(id) < 40 && strspn(id, "0123456789-") == strlen(id);
}

static void push(struct chat *c, json_object *o)
{
    if (c->n == c->cap) {
        int cap = c->cap ? c->cap * 2 : 64;
        json_object **e = realloc(c->e, cap * sizeof *e);
        if (!e) { json_object_put(o); return; }
        c->e = e;
        c->cap = cap;
    }
    c->e[c->n++] = o;
}

/* 세션 파일에 쓰기 락. 다른 프로세스가 잡고 있으면 실패 */
static int lock_session(int fd)
{
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    TRACE("fcntl(%d, F_SETLK, F_WRLCK) [session lock]", fd);
    return fcntl(fd, F_SETLK, &fl);
}

/* latest 링크를 원자적으로 교체: 임시 이름으로 symlink 후 rename */
static void set_latest(const char *id)
{
    char tmp[PATH_MAX], link[PATH_MAX], target[64];
    snprintf(target, sizeof target, "%s.jsonl", id);
    snprintf(tmp, sizeof tmp, "%s/.latest-%d", sessions_dir(), (int)getpid());
    snprintf(link, sizeof link, "%s/latest", sessions_dir());
    unlink(tmp);
    TRACE("symlink(\"%s\", latest) ; rename", target);
    if (symlink(target, tmp) == 0 && rename(tmp, link) < 0) unlink(tmp);
}

int chat_create(struct chat *c)
{
    char host[256] = "unknown", cwd[PATH_MAX] = "?", ts[32];
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(ts, sizeof ts, "%Y%m%d-%H%M%S", &tm);
    /* 같은 초에 같은 프로세스가 /new 하면 이름이 겹친다 → O_EXCL 실패 시 -2, -3 … 을 붙인다 */
    for (int k = 1; k < 100; k++) {
        if (k == 1) snprintf(c->id, sizeof c->id, "%s-%d", ts, (int)(getpid() % 100000));
        else snprintf(c->id, sizeof c->id, "%s-%d-%d", ts, (int)(getpid() % 100000), k);
        snprintf(c->path, sizeof c->path, "%s/%s.jsonl", sessions_dir(), c->id);
        TRACE("open(\"%s\", O_WRONLY|O_CREAT|O_EXCL|O_APPEND, 0600)", c->path);
        c->fd = open(c->path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND, 0600);
        if (c->fd >= 0 || errno != EEXIST) break;
    }
    if (c->fd < 0) { c->id[0] = '\0'; return -1; }
    lock_session(c->fd);
    gethostname(host, sizeof host - 1);
    if (!getcwd(cwd, sizeof cwd)) strcpy(cwd, "?");
    struct passwd *pw = getpwuid(getuid());
    const char *model = getenv("HAETAE_MODEL");
    json_object *h = json_object_new_object();
    json_object_object_add(h, "type", json_object_new_string("session"));
    json_object_object_add(h, "v", json_object_new_int(1));
    json_object_object_add(h, "id", json_object_new_string(c->id));
    json_object_object_add(h, "host", json_object_new_string(host));
    json_object_object_add(h, "user", json_object_new_string(pw ? pw->pw_name : "?"));
    json_object_object_add(h, "cwd", json_object_new_string(cwd));
    json_object_object_add(h, "model", json_object_new_string(model && *model ? model : "gpt-6-luna"));
    json_object_object_add(h, "haetae", json_object_new_string(HAETAE_VERSION));
    if (sys_root_set()) json_object_object_add(h, "root", json_object_new_string(getenv("HAETAE_ROOT")));
    chat_add(c, h);
    set_latest(c->id);
    return 0;
}

int chat_add(struct chat *c, json_object *o)
{
    char ts[40];
    if (c->fd < 0 && chat_create(c) < 0) {
        fprintf(stderr, "haetae: session file: %s\n", strerror(errno));
        json_object_put(o);
        return -1;
    }
    now_iso(ts, sizeof ts);
    json_object_object_add(o, "seq", json_object_new_int(c->n));
    json_object_object_add(o, "ts", json_object_new_string(ts));
    const char *s = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);
    size_t n = strlen(s);
    char *line = malloc(n + 1);
    int rc = -1;
    if (line) {
        memcpy(line, s, n);
        line[n] = '\n';                       /* 한 줄을 write 한 번에: 중간에 죽어도 줄 단위로만 잘림 */
        rc = write_all(c->fd, line, n + 1);
        free(line);
    }
    push(c, o);
    return rc;
}

static json_object *parse_lines(char *buf, int *bad)
{
    json_object *arr = json_object_new_array();
    for (char *save = NULL, *l = strtok_r(buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        json_object *o = json_tokener_parse(l);
        if (o && json_object_is_type(o, json_type_object)) json_object_array_add(arr, o);
        else { json_object_put(o); if (bad) (*bad)++; }   /* 비정상 종료로 잘린 마지막 줄 등 */
    }
    return arr;
}

static int resolve_id(const char *id, char *out, size_t n)
{
    if (strcmp(id, "latest")) { snprintf(out, n, "%s", id); return chat_valid_id(out) ? 0 : -1; }
    char link[PATH_MAX], target[64];
    snprintf(link, sizeof link, "%s/latest", sessions_dir());
    TRACE("readlink(\"%s\")", link);
    ssize_t k = readlink(link, target, sizeof target - 1);
    if (k <= 6) return -1;
    target[k - 6] = '\0';                     /* ".jsonl" 떼기 */
    snprintf(out, n, "%s", target);
    return chat_valid_id(out) ? 0 : -1;
}

int chat_load(struct chat *c, const char *id, char *err, size_t errsz)
{
    chat_init(c);
    if (resolve_id(id, c->id, sizeof c->id) < 0) { snprintf(err, errsz, "잘못된 세션 id: %s", id); return -1; }
    snprintf(c->path, sizeof c->path, "%s/%s.jsonl", sessions_dir(), c->id);
    size_t len;
    char *buf = read_file(c->path, MAX_SESSION_FILE, &len);
    if (!buf) { snprintf(err, errsz, "세션 %s: %s", c->id, strerror(errno)); return -1; }
    int bad = 0, need_nl = len && buf[len - 1] != '\n';
    json_object *arr = parse_lines(buf, &bad);
    free(buf);
    for (size_t i = 0; i < json_object_array_length(arr); i++)
        push(c, json_object_get(json_object_array_get_idx(arr, i)));
    json_object_put(arr);
    if (!c->n || strcmp(chat_type(c, 0), "session")) { snprintf(err, errsz, "세션 파일 형식이 아님"); chat_close(c); return -1; }
    TRACE("open(\"%s\", O_WRONLY|O_APPEND)", c->path);
    c->fd = open(c->path, O_WRONLY | O_APPEND);
    if (c->fd < 0 || lock_session(c->fd) < 0) {
        snprintf(err, errsz, "다른 haetae가 이 세션을 사용 중입니다 (%s)", c->id);
        chat_close(c);
        return -1;
    }
    if (need_nl) write_all(c->fd, "\n", 1);  /* 잘린 줄 뒤에 붙여 쓰지 않도록 */
    if (bad) fprintf(stderr, "haetae: 세션 %s: 읽을 수 없는 줄 %d개를 건너뜀\n", c->id, bad);
    set_latest(c->id);
    return 0;
}

void chat_close(struct chat *c)
{
    for (int i = 0; i < c->n; i++) json_object_put(c->e[i]);
    free(c->e);
    if (c->fd >= 0) close(c->fd);       /* 락 해제 */
    chat_init(c);
}

const char *chat_type(struct chat *c, int i)
{
    json_object *t;
    return i >= 0 && i < c->n && json_object_object_get_ex(c->e[i], "type", &t) ? json_object_get_string(t) : "";
}

int chat_last_compaction(struct chat *c)
{
    for (int i = c->n - 1; i > 0; i--)
        if (!strcmp(chat_type(c, i), "compaction")) return i;
    return -1;
}

int chat_is_target(struct chat *c, const char *path)
{
    for (int i = 0; i < c->n; i++) {
        json_object *f;
        if (strcmp(chat_type(c, i), "tool") || !json_object_object_get_ex(c->e[i], "findings", &f)) continue;
        for (size_t k = 0; k < json_object_array_length(f); k++) {
            char buf[LINE_MAX_LEN], *fs[4];
            split_finding(json_object_get_string(json_object_array_get_idx(f, k)), buf, sizeof buf, fs);
            if (!strcmp(fs[2], path)) return 1;
        }
    }
    return 0;
}

json_object *chat_tool_entry(const char *by, const char *call, int blocked, const char *reason,
                             long ms, const struct finding_list *fl)
{
    json_object *o = json_object_new_object(), *arr = json_object_new_array();
    json_object_object_add(o, "type", json_object_new_string("tool"));
    json_object_object_add(o, "by", json_object_new_string(by));
    json_object_object_add(o, "call", json_object_new_string(call));
    json_object_object_add(o, "blocked", json_object_new_boolean(blocked));
    if (reason) json_object_object_add(o, "reason", json_object_new_string(reason));
    json_object_object_add(o, "ms", json_object_new_int64(ms));
    for (int r = 0; fl && r < 4; r++)                 /* 위험도 높은 순으로 저장 */
        for (int i = 0; i < fl->n; i++)
            if (level_rank(fl->v[i]) == r) json_object_array_add(arr, json_object_new_string(fl->v[i]));
    json_object_object_add(o, "findings", arr);
    return o;
}

/* ---------- 목록 ---------- */
json_object *chat_read_json(const char *id)
{
    char path[PATH_MAX];
    if (!chat_valid_id(id)) return NULL;
    snprintf(path, sizeof path, "%s/%s.jsonl", sessions_dir(), id);
    char *buf = read_file(path, MAX_SESSION_FILE, NULL);
    if (!buf) return NULL;
    json_object *arr = parse_lines(buf, NULL);
    free(buf);
    return arr;
}

static int by_name_desc(const void *a, const void *b) { return strcmp(*(char *const *)b, *(char *const *)a); }

json_object *chat_list_json(int max)
{
    json_object *out = json_object_new_array();
    TRACE("opendir(\"%s\")", sessions_dir());
    DIR *d = opendir(sessions_dir());
    if (!d) return out;
    char *names[4096];
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) && n < 4096) {
        size_t L = strlen(e->d_name);
        if (L > 6 && !strcmp(e->d_name + L - 6, ".jsonl") && e->d_name[0] != '.')
            names[n++] = strndup(e->d_name, L - 6);
    }
    closedir(d);
    qsort(names, n, sizeof *names, by_name_desc);      /* id가 시각으로 시작 → 최신순 */
    for (int i = 0; i < n; i++) {
        json_object *arr = i < max ? chat_read_json(names[i]) : NULL, *v;
        if (arr) {
            json_object *item = json_object_new_object();
            int msgs = 0, tools = 0;
            long in = 0, outk = 0;
            const char *title = NULL, *updated = NULL, *risk = NULL;
            for (size_t k = 0; k < json_object_array_length(arr); k++) {
                json_object *x = json_object_array_get_idx(arr, k), *t;
                const char *type = json_object_object_get_ex(x, "type", &t) ? json_object_get_string(t) : "";
                if (json_object_object_get_ex(x, "ts", &t)) updated = json_object_get_string(t);
                if (!strcmp(type, "user")) { msgs++; if (!title && json_object_object_get_ex(x, "text", &t)) title = json_object_get_string(t); }
                if (!strcmp(type, "tool")) tools++;
                if (!strcmp(type, "assistant")) {
                    if (json_object_object_get_ex(x, "in", &t)) in += json_object_get_int64(t);
                    if (json_object_object_get_ex(x, "out", &t)) outk += json_object_get_int64(t);
                    if (json_object_object_get_ex(x, "risk", &t)) risk = json_object_get_string(t);
                }
            }
            json_object *h = json_object_array_get_idx(arr, 0);
            json_object_object_add(item, "id", json_object_new_string(names[i]));
            json_object_object_add(item, "started", json_object_object_get_ex(h, "ts", &v) ? json_object_get(v) : NULL);
            json_object_object_add(item, "updated", updated ? json_object_new_string(updated) : NULL);
            json_object_object_add(item, "title", title ? json_object_new_string(title) : NULL);
            json_object_object_add(item, "risk", risk ? json_object_new_string(risk) : NULL);
            json_object_object_add(item, "questions", json_object_new_int(msgs));
            json_object_object_add(item, "tools", json_object_new_int(tools));
            json_object_object_add(item, "usd", json_object_new_double(llm_cost(in, outk)));
            json_object_array_add(out, item);
            json_object_put(arr);
        }
        free(names[i]);
    }
    return out;
}

void chat_list_print(int max)
{
    json_object *arr = chat_list_json(max), *v;
    if (!json_object_array_length(arr)) puts("저장된 세션이 없습니다.");
    for (size_t i = 0; i < json_object_array_length(arr); i++) {
        json_object *x = json_object_array_get_idx(arr, i);
        const char *id = json_object_object_get_ex(x, "id", &v) ? json_object_get_string(v) : "?";
        const char *title = json_object_object_get_ex(x, "title", &v) && v ? json_object_get_string(v) : "(직접 점검만)";
        const char *risk = json_object_object_get_ex(x, "risk", &v) && v ? json_object_get_string(v) : "";
        int q = json_object_object_get_ex(x, "questions", &v) ? json_object_get_int(v) : 0;
        int t = json_object_object_get_ex(x, "tools", &v) ? json_object_get_int(v) : 0;
        printf("  %s  %s%-6s%s 질문 %2d 도구 %3d  %.60s\n", id, level_color(risk), risk, color_reset(), q, t, title);
    }
    json_object_put(arr);
    puts("이어서 하려면: /resume <id>  (가장 최근: /resume latest, 실행 시 haetae -c)");
}
