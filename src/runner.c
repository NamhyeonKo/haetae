/* runner.c — runs each inspection tool in an isolated child process and collects results over a System V message queue.
 * The parent shows progress of parallel checks from the completion messages on the queue. */
#include "haetae.h"

#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_PARALLEL 16
#define TOOL_TIMEOUT 15

struct qmsg { long mtype; char text[LINE_MAX_LEN]; };

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000;
}
static int msqid = -1;
static pid_t owner;

static const struct tool_def tools[] = {
    /* needs_root=0: even when run as root the child drops to nobody */
    { "perm", tool_perm, 1, "path", "perm <dir>             world-writable files and directories",
      "perm <dir>             world-writable 파일·디렉터리" },
    { "suid", tool_suid, 1, "path", "suid <dir>             SUID/SGID files", "suid <dir>             SUID/SGID 파일" },
    { "users", tool_users, 1, NULL, "users                  duplicate UID 0, system accounts that can log in, empty passwords",
      "users                  UID 0 중복, 로그인 가능한 시스템 계정, 빈 비밀번호" },
    { "authlog", tool_authlog, 1, NULL, "authlog [hours 1-168]  SSH brute force, success after failures",
      "authlog [시간 1-168]   SSH 무차별 대입, 실패 후 성공" },
    { "logins", tool_logins, 1, NULL, "logins [hours 1-720]   wtmp/btmp login records (remote root logins)",
      "logins [시간 1-720]    wtmp·btmp 로그인 기록 (원격 root 로그인)" },
    { "procs", tool_procs, 1, NULL, "procs                  processes with deleted binaries or running from /tmp",
      "procs                  삭제된 바이너리·/tmp에서 실행 중인 프로세스" },
    { "cpu", tool_cpu, 1, NULL, "cpu                    CPU-heavy processes (coin miners)",
      "cpu                    CPU 과다 사용 프로세스 (코인 채굴기)" },
    { "ports", tool_ports, 1, NULL, "ports                  listening ports, backdoor ports", "ports                  LISTEN 포트, 백도어 포트" },
    { "conns", tool_conns, 1, NULL, "conns                  established TCP (reverse shells, outbound traffic)",
      "conns                  연결된 TCP (리버스 쉘·외부 통신)" },
    { "cron", tool_cron, 1, NULL, "cron                   scheduled jobs (persistence, script permissions)",
      "cron                   예약 작업 (지속 수단, 실행 파일 권한)" },
    { "persist", tool_persist, 1, NULL, "persist                ld.so.preload, rc.local, systemd services, shell init files",
      "persist                ld.so.preload, rc.local, systemd 서비스, 쉘 초기화 파일" },
    { "ssh", tool_ssh, 1, NULL, "ssh                    sshd config, authorized_keys", "ssh                    sshd 설정, authorized_keys" },
    { "sudoers", tool_sudoers, 1, NULL, "sudoers                passwordless sudo, shell-escape commands",
      "sudoers                비밀번호 없는 sudo, 쉘 탈출 명령" },
    { "recent", tool_recent, 1, NULL, "recent [hours] [dir]   timeline of recently changed files (timestamp tampering)",
      "recent [시간] [dir]    최근 바뀐 파일 타임라인 (시각 조작 의심)" },
    { "hash", tool_hash, 1, "path", "hash <check|init> <dir> file changes against a baseline",
      "hash <check|init> <dir> 기준선 대비 파일 변경" },
    { "trap_sessions", tool_trap_sessions, 1, NULL,
      "trap_sessions [hours]  honeypot (decoy account) sessions: IP, dwell time, commands, bait access, AI signals",
      "trap_sessions [시간]   허니팟(미끼 계정) 세션 목록: IP, 체류, 명령 수, 미끼 접근, AI 신호" },
    { "trap_replay", tool_trap_replay, 1, "session", "trap_replay <session>  command timeline of a honeypot session",
      "trap_replay <세션>     허니팟 세션의 명령 타임라인" },
    { "trap_stats", tool_trap_stats, 1, NULL, "trap_stats             live statistics of the honeypot daemon",
      "trap_stats             허니팟 수집 데몬 실시간 통계" },
    { "trap_iocs", tool_trap_iocs, 1, "session", "trap_iocs <session>    IOCs of a honeypot session: IPs, download URLs, typed passwords, canaries",
      "trap_iocs <세션>       허니팟 세션의 IOC: IP, 다운로드 URL, 입력 비밀번호, 카나리" },
    { "view", tool_view, 0, "path", "view <file>            head of a file (AI: only files reported by tools, never secret files)",
      "view <file>            파일 앞부분 보기 (AI는 도구가 보고한 파일만, 비밀정보 파일 제외)" },
    { "filter", NULL, 0, NULL, "filter <tool|all> [HIGH,MEDIUM] [keyword…] [top N]  filter earlier results of this session (no system access)",
      "filter <도구|all> [HIGH,MEDIUM] [키워드…] [top N]  이번 세션의 이전 결과 걸러 보기 (시스템 접근 없음)" },
    { "count", NULL, 0, NULL, "count <tool|all> [level|target|tool]  count earlier results of this session (no system access)",
      "count <도구|all> [level|target|tool]  이번 세션의 이전 결과를 기준별로 세기 (시스템 접근 없음)" },
    { NULL, NULL, 0, NULL, NULL, NULL },
};

const char *const SCAN_TOOLS[] = { "users", "authlog", "logins", "procs", "cpu", "ports", "conns",
                                   "cron", "persist", "ssh", "sudoers", "recent", NULL };

const struct tool_def *tool_list(void) { return tools; }

const struct tool_def *tool_find(const char *name)
{
    for (const struct tool_def *t = tools; t->name; t++)
        if (!strcmp(t->name, name)) return t;
    return NULL;
}

static void runner_cleanup(void)
{
    if (msqid >= 0 && getpid() == owner) {
        TRACE("msgctl(%d, IPC_RMID)", msqid);
        msgctl(msqid, IPC_RMID, NULL);
        msqid = -1;
    }
}

void runner_init(void)
{
    owner = getpid();
    TRACE("msgget(IPC_PRIVATE, 0600)");
    msqid = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    if (msqid < 0) { perror("haetae: msgget"); exit(1); }
    atexit(runner_cleanup);
    /* As root, some tool children drop to nobody. The queue owner must become nobody so those
     * children can msgsnd (the root parent skips permission checks, so it can still read). */
    if (getuid() == 0) {
        struct passwd *pw = getpwnam("nobody");
        struct msqid_ds ds;
        if (pw && msgctl(msqid, IPC_STAT, &ds) == 0) {
            ds.msg_perm.uid = pw->pw_uid;
            ds.msg_perm.gid = pw->pw_gid;
            TRACE("msgctl(%d, IPC_SET, owner=nobody)", msqid);
            if (msgctl(msqid, IPC_SET, &ds) < 0) perror("haetae: msgctl IPC_SET");
        }
    }
}

/* ---------- child side ---------- */
static int child_emits;

static void child_send(const char *text)
{
    struct qmsg m = { .mtype = getpid() };
    size_t n = strlen(text);
    if (n >= sizeof m.text) n = sizeof m.text - 1;
    memcpy(m.text, text, n);
    m.text[n] = '\0';
    TRACE("msgsnd(%d, \"%.60s\")", msqid, m.text);
    while (msgsnd(msqid, &m, n + 1, 0) < 0 && errno == EINTR) {}
}

/* tabs and newlines inside a field become spaces (keeps the one-line-per-finding format) */
static void clean(char *dst, size_t n, const char *src)
{
    snprintf(dst, n, "%s", src ? src : "-");
    for (char *p = dst; *p; p++)
        if (*p == '\t' || *p == '\n' || *p == '\r') *p = ' ';
}

static void child_emit(const char *lv, const char *tool, const char *target, const char *desc)
{
    char t[256], d[LINE_MAX_LEN], line[LINE_MAX_LEN];
    clean(t, sizeof t, target);
    clean(d, sizeof d, desc);
    strip_root(t);                                 /* demo mode: the AI only sees paths relative to the fake root, like /opt/... */
    strip_root(d);
    snprintf(line, sizeof line, "%s\t%s\t%s\t%s", lv, tool, t, d);
    child_emits++;
    child_send(line);
}

static void child_main(const struct tool_def *t, int argc, char **argv)
{
    sigset_t none;
    struct sigaction dfl = { .sa_handler = SIG_DFL };
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
    sigaction(SIGINT, &dfl, NULL);
    signal(SIGXFSZ, SIG_IGN);           /* writing a file fails with EFBIG instead of killing the child */

    struct rlimit cpu = { 10, 10 }, fsz = { 0, 0 };
    TRACE("setrlimit(RLIMIT_CPU, 10s) [%s]", t->name);
    setrlimit(RLIMIT_CPU, &cpu);
    if (!(!strcmp(t->name, "hash") && argc > 0 && !strcmp(argv[0], "init"))) {
        TRACE("setrlimit(RLIMIT_FSIZE, 0) [%s]", t->name);
        setrlimit(RLIMIT_FSIZE, &fsz);  /* inspection tools never write files */
    }
    if (getuid() == 0 && !t->needs_root) {
        TRACE("getpwnam(\"nobody\")");
        struct passwd *pw = getpwnam("nobody");
        TRACE("setgroups(0) ; setgid ; setuid(nobody) [%s]", t->name);
        if (!pw || setgroups(0, NULL) < 0 || setgid(pw->pw_gid) < 0 || setuid(pw->pw_uid) < 0) _exit(1);
    }
    if (getenv("HAETAE_TEST_HANG"))      /* test: a hung tool → timeout */
        for (;;) pause();

    char pbuf[3][4096];                            /* demo mode: path arguments go under the fake root */
    char *av[3];
    for (int i = 0; i < argc && i < 3; i++) av[i] = (char *)arg_path(argv[i], pbuf[i], sizeof pbuf[i]);
    int rc = t->fn(argc, av, child_emit);
    if (rc < 0) {
        char d[256];
        snprintf(d, sizeof d, "error: %s", strerror(errno));
        child_emit("INFO", t->name, argc ? argv[argc - 1] : "-", d);
    } else if (!child_emits) {
        child_emit("INFO", t->name, "-", "no issues");
    }
    if (sys_root_set() && (!strcmp(t->name, "procs") || !strcmp(t->name, "cpu") ||
                           !strcmp(t->name, "ports") || !strcmp(t->name, "conns"))) {
        child_emit("INFO", t->name, "/proc", T("data source: /proc of the current environment (HAETAE_ROOT not applied)",
                                               "데이터 출처: 현재 실행 환경의 /proc (HAETAE_ROOT 미적용)"));
    }
    child_send("__DONE__");
    _exit(rc < 0 ? 1 : 0);
}

/* ---------- parent side ---------- */
int run_tools_parallel(struct tool_req *reqs, int n, struct finding_list *out)
{
    pid_t pids[MAX_PARALLEL];
    int done[MAX_PARALLEL] = { 0 }, left = 0, rc = 0, timed_out = 0;
    if (n > MAX_PARALLEL) n = MAX_PARALLEL;

    long t0 = now_ms();
    fflush(stdout);
    fflush(stderr);
    for (int i = 0; i < n; i++) {
        const struct tool_def *t = tool_find(reqs[i].name);
        pids[i] = -1;
        done[i] = 1;
        if (!t) continue;
        TRACE("fork() -> tool %s", t->name);
        pid_t pid = fork();
        if (pid == 0) child_main(t, reqs[i].argc, reqs[i].argv);
        if (pid < 0) {
            char line[128];
            snprintf(line, sizeof line, "INFO\t%s\t-\tfork failed: %s", t->name, strerror(errno));
            fl_add(&out[i], line);
            rc = -1;
            continue;
        }
        pids[i] = pid;
        done[i] = 0;
        left++;
    }

    int total = left;
    int progress = total > 1 && g_interactive && isatty(STDERR_FILENO) && !g_trace;
    if (progress) fprintf(stderr, T("\r[0/%d] checking...", "\r[0/%d] 점검 중..."), total);

    g_alarm = 0;
    TRACE("alarm(%d)", TOOL_TIMEOUT);
    alarm(TOOL_TIMEOUT);
    TRACE("msgrcv(%d) loop, children=%d", msqid, left);
    while (left > 0) {
        struct qmsg m;
        ssize_t r = msgrcv(msqid, &m, sizeof m.text, 0, 0);
        if (r < 0) {
            if (errno != EINTR) { perror("haetae: msgrcv"); rc = -1; break; }
            if (g_cancel) { rc = -2; break; }
            if (g_alarm) { timed_out = 1; rc = -1; break; }
            continue;
        }
        m.text[sizeof m.text - 1] = '\0';
        int k = -1;
        for (int i = 0; i < n; i++)
            if (pids[i] == (pid_t)m.mtype && !done[i]) k = i;
        if (k < 0) continue;                       /* leftover message from an earlier cancelled run */
        if (!strcmp(m.text, "__DONE__")) {
            done[k] = 1;
            left--;
            reqs[k].ms = now_ms() - t0;
            if (progress) fprintf(stderr, T("\r[%d/%d] checking...", "\r[%d/%d] 점검 중..."), total - left, total);
        } else fl_add(&out[k], m.text);
    }
    alarm(0);

    for (int i = 0; i < n; i++) {
        if (pids[i] < 0) continue;
        if (!done[i]) {
            int sig = rc == -2 ? SIGTERM : SIGKILL;
            TRACE("kill(%d, %s)", (int)pids[i], sig == SIGTERM ? "SIGTERM" : "SIGKILL");
            kill(pids[i], sig);
            if (timed_out) {
                char line[96];
                snprintf(line, sizeof line, "INFO\t%s\t-\ttimeout (%ds)", reqs[i].name, TOOL_TIMEOUT);
                fl_add(&out[i], line);
                reqs[i].ms = TOOL_TIMEOUT * 1000L;
            }
        }
        TRACE("waitpid(%d)", (int)pids[i]);
        int status;
        pid_t waited;
        do { waited = waitpid(pids[i], &status, 0); } while (waited < 0 && errno == EINTR);
        if (rc == 0 && (waited < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0)) rc = -1;
    }
    struct qmsg junk;      /* drain messages left by dead children */
    while (msgrcv(msqid, &junk, sizeof junk.text, 0, IPC_NOWAIT) >= 0) {}

    if (progress) fputs("\r\033[K", stderr);
    return rc;
}

int run_tool(const char *name, int argc, char **argv, struct finding_list *out)
{
    struct tool_req r = { .argc = argc > 3 ? 3 : argc };
    snprintf(r.name, sizeof r.name, "%s", name);
    for (int i = 0; i < r.argc; i++) r.argv[i] = argv[i];
    return run_tools_parallel(&r, 1, out);
}
