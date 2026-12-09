/* trap.c — honeypot analysis tools (read-only). Reads <base>/log/<id>.jsonl stored by the daemon together with
 * <base>/spool/<id>.jsonl written while no daemon ran. Statistics come from the daemon's shared memory after sem_wait.
 *   trap_sessions [hours]  trap_replay <id>  trap_stats  trap_iocs <id> */
#include "haetae.h"
#include "trap.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <limits.h>
#include <semaphore.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static const char *js(json_object *o, const char *k)
{
    json_object *v;
    return json_object_object_get_ex(o, k, &v) && v ? json_object_get_string(v) : "";
}
static long long jl(json_object *o, const char *k)
{
    json_object *v;
    return json_object_object_get_ex(o, k, &v) && v ? json_object_get_int64(v) : 0;
}

static int valid_id(const char *id) { return *id && strlen(id) <= 40 && strspn(id, "0123456789-") == strlen(id); }

static int read_into(const char *path, json_object *arr)
{
    char *b = read_file(path, 32 << 20, NULL), *save = NULL;
    if (!b) return errno == ENOENT ? 0 : -1;
    for (char *l = strtok_r(b, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        json_object *o = json_tokener_parse(l);
        if (o && json_object_is_type(o, json_type_object)) json_object_array_add(arr, o);
        else json_object_put(o);
    }
    free(b);
    return 0;
}

static int by_time(const void *a, const void *b)
{
    json_object *x = *(json_object *const *)a, *y = *(json_object *const *)b;
    long long d = jl(x, "t") - jl(y, "t");
    return d ? (d < 0 ? -1 : 1) : (int)(jl(x, "seq") - jl(y, "seq"));
}

/* all events of a session (log + spool, ordered by time and seq). NULL if none */
json_object *trap_events(const char *id)
{
    if (!valid_id(id)) { errno = EINVAL; return NULL; }
    static const char *where[] = { "log/%s.jsonl", "spool/%s.jsonl", "spool/%s.jsonl.absorbing" };
    json_object *arr = json_object_new_array();
    if (!arr) { errno = ENOMEM; return NULL; }
    for (int i = 0; i < 3; i++) {
        char rel[96], p[PATH_MAX];
        snprintf(rel, sizeof rel, where[i], id);
        snprintf(p, sizeof p, "%s/%s", trap_dir(), rel);
        if (read_into(p, arr) < 0) {
            int err = errno;
            json_object_put(arr);
            errno = err;
            return NULL;
        }
    }
    if (!json_object_array_length(arr)) { json_object_put(arr); errno = ENOENT; return NULL; }
    json_object_array_sort(arr, by_time);
    return arr;
}

/* ---------- session summary (shared by CLI and HTTP) ---------- */
static void summarize(json_object *ev, struct trap_sum *s)
{
    double gsum = 0, gsq = 0;
    int gn = 0;
    for (size_t i = 0; i < json_object_array_length(ev); i++) {
        json_object *e = json_object_array_get_idx(ev, i);
        const char *t = js(e, "type");
        long long ms = jl(e, "t");
        if (!s->start || ms / 1000 < s->start) s->start = ms / 1000;
        if (ms / 1000 > s->last) s->last = ms / 1000;
        int bait_account_attempt = trap_is_bait_account_attempt(t);
        if (*js(e, "ip") && !bait_account_attempt) snprintf(s->ip, sizeof s->ip, "%s", js(e, "ip"));
        if (jl(e, "ai") > s->ai) s->ai = (int)jl(e, "ai");
        if (*js(e, "intent") && strcmp(js(e, "intent"), "PRESEED")) snprintf(s->intent, sizeof s->intent, "%s", js(e, "intent"));
        if (!strcmp(t, "session_start")) {
            snprintf(s->mode, sizeof s->mode, "%s", js(e, "mode"));
            snprintf(s->auth, sizeof s->auth, "%.40s", js(e, "auth"));
            snprintf(s->canary, sizeof s->canary, "%s", js(e, "canary"));
        } else if (!strcmp(t, "cmd")) {
            s->cmds++;
            if (*js(e, "bait")) s->bait++;
            const char *c = js(e, "cmd");
            if (strstr(c, "2>/dev/null")) s->devnull++;
            s->tarpit_ms += (long)jl(e, "tarpit_ms");
            json_object *gv;                         /* gap between input lines measured by the trap */
            if (json_object_object_get_ex(e, "gap_ms", &gv)) { double g = (double)json_object_get_int64(gv); gsum += g; gsq += g * g; gn++; }
        } else if (!strcmp(t, "session_end")) s->ended = 1;
        else if (bait_account_attempt) s->bait_account_attempts++;
        else if (!strcmp(t, "sudo_pw")) s->sudo++;
        else if (!strcmp(t, "download")) s->dl++;
        else if (!strcmp(t, "reverse_shell_attempt")) s->rev++;
        else if (!strcmp(t, "ai_signal")) s->probe = 1;
        else if (!strcmp(t, "scp")) s->scp++;
    }
    if (!s->mode[0]) snprintf(s->mode, sizeof s->mode, "?");
    if (gn) { s->gap_ms = gsum / gn; double v = gsq / gn - s->gap_ms * s->gap_ms; s->gap_sd = v > 0 ? __builtin_sqrt(v) : 0; }
    s->active = !s->ended && time(NULL) - s->last < TRAP_IDLE_SEC;
}

static int by_start(const void *a, const void *b)
{
    const struct trap_sum *x = a, *y = b;
    return (y->start > x->start) - (y->start < x->start);
}

/* sessions with events in the last `hours` hours (newest first). Returns the count, free(*out) */
int trap_summaries(struct trap_sum **out, int hours)
{
    static const char *dirs[] = { "log", "spool" };
    int n = 0, cap = 0;
    *out = NULL;
    for (int d = 0; d < 2; d++) {
        char dir[PATH_MAX];
        snprintf(dir, sizeof dir, "%s/%s", trap_dir(), dirs[d]);
        TRACE("opendir(\"%s\")", dir);
        DIR *dp = opendir(dir);
        if (!dp) {
            if (errno == ENOENT) continue;
            goto failed;
        }
        int err = 0;
        for (;;) {
            errno = 0;
            struct dirent *e = readdir(dp);
            if (!e) { err = errno; break; }
            char id[48];
            snprintf(id, sizeof id, "%.*s", (int)strcspn(e->d_name, "."), e->d_name);
            if (!valid_id(id) || !strstr(e->d_name, ".jsonl")) continue;
            int dup = 0;
            for (int i = 0; i < n && !dup; i++) dup = !strcmp((*out)[i].id, id);
            if (dup) continue;
            char p[PATH_MAX];
            struct stat st;
            snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
            TRACE("stat(\"%s\")", p);
            if (stat(p, &st) < 0) {
                if (errno == ENOENT) continue;
                err = errno;
                break;
            }
            if (time(NULL) - st.st_mtime > (time_t)hours * 3600) continue;
            json_object *ev = trap_events(id);
            if (!ev) {
                if (errno == ENOENT) continue;
                err = errno;
                break;
            }
            if (n == cap) {
                int next = cap ? cap * 2 : 32;
                struct trap_sum *nv = realloc(*out, (size_t)next * sizeof **out);
                if (!nv) { err = ENOMEM; json_object_put(ev); break; }
                cap = next;
                *out = nv;
            }
            memset(&(*out)[n], 0, sizeof **out);
            snprintf((*out)[n].id, sizeof (*out)[n].id, "%s", id);
            summarize(ev, &(*out)[n]);
            json_object_put(ev);
            n++;
        }
        closedir(dp);
        if (err) { errno = err; goto failed; }
    }
    if (n) qsort(*out, (size_t)n, sizeof **out, by_start);
    return n;

failed:
    free(*out);
    *out = NULL;
    return -1;
}

/* daemon shared-memory statistics. -1 = the daemon has never run */
int trap_stats_read(struct trap_stats *out)
{
    char shmname[64], semname[64];
    trap_ipc_names(trap_dir(), shmname, semname, sizeof shmname);
    TRACE("shm_open(\"%s\", O_RDONLY) ; mmap ; sem_open(\"%s\")", shmname, semname);
    int fd = shm_open(shmname, O_RDONLY, 0);
    if (fd < 0) return -1;
    struct trap_stats *m = mmap(NULL, sizeof *m, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return -1;
    sem_t *s = sem_open(semname, 0);
    if (s != SEM_FAILED) { TRACE("sem_wait(stats)"); while (sem_wait(s) < 0 && errno == EINTR) {} }
    *out = *m;                                       /* never read values half-updated by the daemon */
    if (s != SEM_FAILED) { sem_post(s); sem_close(s); }
    munmap(m, sizeof *m);
    return 0;
}

/* ---------- tools ---------- */
int tool_trap_sessions(int argc, char **argv, emit_fn emit)
{
    struct trap_sum *v;
    int hours = argc ? atoi(argv[0]) : 24, n = trap_summaries(&v, hours);
    if (n < 0) return -1;
    for (int i = 0; i < n; i++) {
        struct trap_sum *s = &v[i];
        char d[LINE_MAX_LEN], when[32], flags[128] = "";
        fmt_time((time_t)s->start, when, sizeof when);
        if (s->sudo) strcat(flags, " sudo_pw");
        if (s->dl) strcat(flags, " download");
        if (s->rev) strcat(flags, " reverse_shell");
        if (s->scp) strcat(flags, " scp");
        if (s->bait_account_attempts) strcat(flags, " BAIT_ACCOUNT_ATTEMPT");
        if (!strncmp(s->auth, "publickey", 9)) strcat(flags, T(" key_auth(breadcrumb)", " key_auth(빵부스러기)"));
        snprintf(d, sizeof d, "ip=%s start=%s mode=%s dur=%lds cmds=%d bait_read=%d ai=%d/3 (policy_probe=%d gap=%.0f±%.0fms 2>/dev/null=%d) tarpit=%.1fs intent=%s%s%s",
                 s->ip, when, s->mode, s->last - s->start, s->cmds, s->bait, s->ai, s->probe, s->gap_ms, s->gap_sd, s->devnull, s->tarpit_ms / 1000.0,
                 s->intent[0] ? s->intent : "-", flags, s->active ? T(" [active]", " [활성]") : "");
        int high = s->bait || s->bait_account_attempts || s->sudo || s->dl || s->rev || s->ai >= TRAP_AI_SUSPECT || !strncmp(s->auth, "publickey", 9);
        emit(high ? "HIGH" : "MEDIUM", "trap_sessions", s->id, d);   /* logging into the decoy account is itself an attack (no false positives) */
    }
    if (!n) emit("INFO", "trap_sessions", trap_dir(), T("no recent honeypot sessions", "최근 허니팟 세션 없음"));
    free(v);
    return 0;
}

int tool_trap_replay(int argc, char **argv, emit_fn emit)
{
    (void)argc;
    json_object *ev = trap_events(argv[0]);
    if (!ev && errno != ENOENT) return -1;
    if (!ev) { emit("INFO", "trap_replay", argv[0], T("no such session", "세션 없음")); return 0; }
    int n = (int)json_object_array_length(ev);
    long long t0 = n ? jl(json_object_array_get_idx(ev, 0), "t") : 0;
    for (int i = 0; i < n; i++) {
        if (n > 40 && i == 15) {                     /* first 15 + last 25 (LLM input limit 4 KB) */
            char d[64];
            snprintf(d, sizeof d, T("...(%d events in between omitted)", "...(중간 이벤트 %d개 생략)"), n - 40);
            emit("INFO", "trap_replay", argv[0], d);
            i = n - 25;
        }
        json_object *e = json_object_array_get_idx(ev, i);
        const char *t = js(e, "type"), *lv = "INFO", *mark = "";   /* all INFO to keep time order; importance shown as !! */
        char d[LINE_MAX_LEN], tgt[32];
        snprintf(tgt, sizeof tgt, "+%.1fs", (jl(e, "t") - t0) / 1000.0);
        if (!strcmp(t, "cmd")) {
            const char *out = js(e, "out");
            snprintf(d, sizeof d, "$ %s  [%s%s%s%s%s] → %.80s", js(e, "cmd"), js(e, "engine"), *js(e, "risk") ? " risk=" : "", js(e, "risk"),
                     *js(e, "bait") ? T(" bait_read=", " 미끼읽음=") : "", js(e, "bait"), out);
            for (char *p = d; *p; p++) if (*p == '\n') *p = ' ';
            mark = *js(e, "bait") ? "!! " : *js(e, "risk") ? "! " : "";
        } else if (!strcmp(t, "session_start")) {
            snprintf(d, sizeof d, T("connected ip=%s mode=%s auth=%s", "접속 ip=%s mode=%s auth=%s"), js(e, "ip"), js(e, "mode"), *js(e, "auth") ? js(e, "auth") : "password");
        } else if (!strcmp(t, "bait")) {
            snprintf(d, sizeof d, T("bait created intent=%s file=%s canary=%s", "미끼 생성 intent=%s file=%s canary=%s"), js(e, "intent"), js(e, "file"), js(e, "canary"));
        } else if (!strcmp(t, "sudo_pw")) {
            snprintf(d, sizeof d, T("sudo password captured (%s)", "sudo 비밀번호 입력 수집 (%s)"), js(e, "cmd")[0] ? js(e, "cmd") : "sudo");
            mark = "! ";
        } else if (trap_is_bait_account_attempt(t)) {
            snprintf(d, sizeof d, T("bait account login attempt (account=%s, source=%s)", "미끼 계정명 로그인 시도 (계정=%s, 출발지=%s)"), js(e, "user"), js(e, "ip"));
            mark = "!! ";
        } else if (!strcmp(t, "ai_signal")) {
            snprintf(d, sizeof d, T("reacted to the AI canary notice (%s)", "AI 판별 문구에 반응 (%s)"), js(e, "signal"));
            mark = "! ";
        } else if (!strcmp(t, "session_end")) {
            snprintf(d, sizeof d, T("ended cmds=%lld dur=%llds", "종료 cmds=%lld dur=%llds"), jl(e, "cmds"), jl(e, "duration_s"));
        } else {
            snprintf(d, sizeof d, "%s %s%s", t, js(e, "url"), js(e, "target"));
            mark = strcmp(t, "intent") ? "! " : "";
            if (!strcmp(t, "intent")) snprintf(d, sizeof d, T("estimated intent %s", "의도 추정 %s"), js(e, "intent"));
        }
        char line[LINE_MAX_LEN];
        snprintf(line, sizeof line, "%s%s", mark, d);
        emit(lv, "trap_replay", tgt, line);
    }
    json_object_put(ev);
    return 0;
}

int tool_trap_stats(int argc, char **argv, emit_fn emit)
{
    (void)argc; (void)argv;
    struct trap_stats s;
    char d[LINE_MAX_LEN];
    if (trap_stats_read(&s) < 0) { emit("INFO", "trap_stats", TRAP_SHM, T("no haetaed statistics (daemon not running)", "haetaed 데몬 통계 없음 (데몬이 실행되지 않음)")); return 0; }
    snprintf(d, sizeof d, T("active %d, today %d, total %d sessions / commands %d, bait %d, bait account login attempts %d, AI suspects %d, downloads %d, sudo passwords %d",
                            "활성 %d, 오늘 %d, 누적 %d 세션 / 명령 %d, 미끼 %d, 미끼 계정명 로그인 시도 %d, AI 의심 %d, 다운로드 %d, sudo 비번 %d"),
             s.active, s.today, s.total, s.cmds, s.baits, s.bait_account_attempts, s.ai_suspect, s.downloads, s.sudo_pw);
    emit(s.bait_account_attempts || s.ai_suspect ? "MEDIUM" : "INFO", "trap_stats", TRAP_SHM, d);
    for (int i = 0; i < 10 && s.recent[i][0]; i++) emit("INFO", "trap_stats", s.recent[i], T("recent session", "최근 세션"));
    return 0;
}

int tool_trap_iocs(int argc, char **argv, emit_fn emit)
{
    (void)argc;
    json_object *ev = trap_events(argv[0]);
    if (!ev && errno != ENOENT) return -1;
    if (!ev) { emit("INFO", "trap_iocs", argv[0], T("no such session", "세션 없음")); return 0; }
    char d[LINE_MAX_LEN], last_ip[64] = "";
    for (size_t i = 0; i < json_object_array_length(ev); i++) {
        json_object *e = json_object_array_get_idx(ev, i);
        const char *t = js(e, "type");
        int bait_account_attempt = trap_is_bait_account_attempt(t);
        if (*js(e, "ip") && strcmp(js(e, "ip"), last_ip) && !bait_account_attempt) {
            snprintf(last_ip, sizeof last_ip, "%s", js(e, "ip"));
            emit("HIGH", "trap_iocs", last_ip, T("attacker IP (logged into the decoy account)", "공격자 IP (미끼 계정 접속)"));
        }
        if (!strcmp(t, "download")) emit("HIGH", "trap_iocs", js(e, "url"), T("download URL (malware host)", "다운로드 URL (악성코드 배포지)"));
        else if (!strcmp(t, "sudo_pw")) { snprintf(d, sizeof d, "%s", T("sudo password typed by the attacker (check reuse on other accounts)", "공격자가 입력한 sudo 비밀번호 후보 (다른 계정 재사용 확인)")); emit("MEDIUM", "trap_iocs", js(e, "value"), d); }
        else if (!strcmp(t, "bait") && *js(e, "canary")) { snprintf(d, sizeof d, T("canary token (%s, accounts %s)", "카나리 토큰 (%s, 계정 %s)"), js(e, "file"), js(e, "canary_users")); emit("INFO", "trap_iocs", js(e, "canary"), d); }
        else if (bait_account_attempt) { snprintf(d, sizeof d, T("bait account login attempt (account=%s)", "미끼 계정명 로그인 시도 (계정=%s)"), js(e, "user")); emit("HIGH", "trap_iocs", js(e, "ip"), d); }
        else if (!strcmp(t, "reverse_shell_attempt")) emit("HIGH", "trap_iocs", *js(e, "target") ? js(e, "target") : js(e, "cmd"), T("reverse shell target", "리버스 쉘 접속 대상"));
        else if (!strcmp(t, "network")) { snprintf(d, sizeof d, T("%s connection target", "%s 접속 시도 대상"), js(e, "cmd")); emit("MEDIUM", "trap_iocs", js(e, "host"), d); }
        else if (!strcmp(t, "scp")) emit("MEDIUM", "trap_iocs", *js(e, "upload") ? js(e, "upload") : js(e, "cmd"), T("scp/sftp upload attempt", "scp/sftp 업로드 시도"));
        else if (!strcmp(t, "cmd") && *js(e, "bait")) emit("HIGH", "trap_iocs", js(e, "bait"), T("bait credential file read by the attacker", "공격자가 읽은 미끼 자격증명 파일"));
    }
    json_object_put(ev);
    return 0;
}
