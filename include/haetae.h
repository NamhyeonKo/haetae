/* haetae.h — 해태: 서버 보안 분석 CLI. 모든 모듈이 공유하는 선언. */
#ifndef HAETAE_H
#define HAETAE_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

struct json_object;

#define HAETAE_VERSION "0.2"
#define LINE_MAX_LEN 512          /* 결과 1줄 = msg queue 메시지 1개 최대 크기 */
#define LLM_DATA_MAX 4096         /* LLM에 넘기는 도구 결과 최대 크기 (호출 1개당) */
#define MAX_AI_STEPS 8
#define MAX_CALLS_PER_STEP 6

/* ---- 전역 상태 (util.c) ---- */
extern int g_trace;               /* --trace: 교안 함수 호출을 stderr에 출력 */
extern int g_color;               /* stdout이 터미널이면 색 사용 */
extern int g_interactive;         /* stdin이 터미널(REPL raw 모드) */
extern int g_think;               /* 생각 모드: 추론을 더 하고 요약을 보여준다 */
extern const char *g_authlog_path; /* --log, 없으면 <root>/var/log/auth.log */
extern volatile sig_atomic_t g_cancel;  /* SIGINT */
extern volatile sig_atomic_t g_alarm;   /* SIGALRM */

void trace_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#define TRACE(...) do { if (g_trace) trace_printf(__VA_ARGS__); } while (0)

/* 결과 1줄: "<LEVEL>\t<tool>\t<target>\t<desc>" */
struct finding_list { char **v; int n, cap; };
void fl_add(struct finding_list *l, const char *line);
void fl_free(struct finding_list *l);
int  level_rank(const char *line);            /* HIGH=0 … INFO=3 */
const char *level_color(const char *level);
const char *color_reset(void);
void print_findings(const struct finding_list *l);
void split_finding(const char *line, char *buf, size_t n, char *f[4]);

typedef void (*emit_fn)(const char *level, const char *tool,
                        const char *target, const char *desc);
typedef void (*walk_fn)(const char *path, const struct stat *st, void *ctx);
int  walk_tree(const char *root, walk_fn fn, void *ctx);
const char *haetae_dir(void);                 /* ~/.haetae (0700) */
const char *uid_name(uid_t uid);
void now_iso(char *buf, size_t n);
void fmt_time(time_t t, char *buf, size_t n); /* 2026-12-01 10:30 */
uint64_t fnv1a(const void *p, size_t n, uint64_t h);
#define FNV_OFFSET 1469598103934665603ULL
int  write_all(int fd, const char *buf, size_t n);
char *read_file(const char *path, size_t max, size_t *len);  /* NUL 종료, free 필요 */

/* 시스템 파일 경로. HAETAE_ROOT=demo/root 이면 그 아래를 실제 루트처럼 본다 (시연·테스트용) */
const char *sys_path(const char *p, char *buf, size_t n);
int  sys_root_set(void);
/* 시연 모드에서 도구의 경로 인자: 절대경로면 가짜 루트 아래로 (chroot처럼 한 경로 체계) */
const char *arg_path(const char *p, char *buf, size_t n);
void strip_root(char *s);                     /* 결과 문자열에서 가짜 루트 접두사를 뗀다 */
/* 다운로드 후 실행·리버스 쉘 같은 의심 명령 패턴이면 이유, 아니면 NULL */
const char *suspicious_cmd(const char *s);
int  in_tmp_dir(const char *p);               /* /tmp /var/tmp /dev/shm */
/* passwd 순회 (HAETAE_ROOT면 <root>/etc/passwd) */
struct passwd;
void pw_open(void);
struct passwd *pw_next(void);
void pw_close(void);

/* /proc/net/tcp{,6} */
struct sockent { char lip[48], rip[48]; unsigned lport, rport, st, uid; unsigned long inode; int v6, any, loop, rloop; };
int  net_read(struct sockent **out);          /* 개수, free(*out) */
int  net_owner(unsigned long inode, char *comm, size_t cn, char *exe, size_t en); /* pid 또는 0 */

/* ---- 점검 도구 (src/tools/) ---- 모두 읽기 전용 (hash init만 기준선 파일을 씀) */
int tool_perm(int argc, char **argv, emit_fn emit);
int tool_suid(int argc, char **argv, emit_fn emit);
int tool_users(int argc, char **argv, emit_fn emit);
int tool_authlog(int argc, char **argv, emit_fn emit);
int tool_procs(int argc, char **argv, emit_fn emit);
int tool_ports(int argc, char **argv, emit_fn emit);
int tool_conns(int argc, char **argv, emit_fn emit);
int tool_hash(int argc, char **argv, emit_fn emit);
int tool_view(int argc, char **argv, emit_fn emit);
int tool_cron(int argc, char **argv, emit_fn emit);
int tool_ssh(int argc, char **argv, emit_fn emit);
int tool_recent(int argc, char **argv, emit_fn emit);
int tool_persist(int argc, char **argv, emit_fn emit);
int tool_sudoers(int argc, char **argv, emit_fn emit);
int tool_logins(int argc, char **argv, emit_fn emit);
int tool_cpu(int argc, char **argv, emit_fn emit);
int tool_trap_sessions(int argc, char **argv, emit_fn emit);
int tool_trap_replay(int argc, char **argv, emit_fn emit);
int tool_trap_stats(int argc, char **argv, emit_fn emit);
int tool_trap_iocs(int argc, char **argv, emit_fn emit);

/* ---- 허니팟 분석 (tools/trap.c): CLI 도구와 HTTP가 같이 쓴다 ---- */
struct trap_sum {
    char id[48], ip[64], mode[12], intent[16], auth[48], canary[8];
    long start, last;
    int cmds, bait, canary_used, ai, sudo, dl, rev, scp, probe, devnull, ended, active;
    double gap_ms, gap_sd;                    /* 명령 간격 평균·표준편차 (AI 판별 근거) */
};
int trap_summaries(struct trap_sum **out, int hours);   /* 최신 순, free(*out) */
struct json_object *trap_events(const char *id);         /* 세션 이벤트 배열 (없으면 NULL) */
struct trap_stats;
int trap_stats_read(struct trap_stats *out);             /* 데몬 공유메모리, -1 = 없음 */

/* fn == NULL 이면 결과 전용 로컬 도구(filter, count): 자식 프로세스 없이 세션 결과만 본다 */
struct tool_def { const char *name; int (*fn)(int, char **, emit_fn); int needs_root; const char *help; };
const struct tool_def *tool_find(const char *name);
const struct tool_def *tool_list(void);       /* {NULL} 로 끝나는 배열 */
/* 허용 목록 검증. from_ai면 더 엄격(절대경로, hash init 금지, view는 보고된 파일만). 0 = 통과 */
struct chat;
int tool_validate(const char *name, int argc, char **argv, int from_ai, struct chat *c,
                  char *err, size_t errsz);

/* ---- 결과 전용 필터 (filter.c) ---- */
int filter_validate(const char *name, int argc, char **argv, char *err, size_t errsz);
int local_tool(struct chat *c, const char *name, int argc, char **argv, struct finding_list *out);

/* ---- 도구 실행기 (runner.c) ---- */
struct tool_req { char name[16]; int argc; char *argv[3]; long ms; };
void runner_init(void);
/* out은 요청별 결과 배열(n개). 0 정상, -2 Ctrl+C 취소 */
int run_tools_parallel(struct tool_req *reqs, int n, struct finding_list *out);
int run_tool(const char *name, int argc, char **argv, struct finding_list *out);
extern const char *const SCAN_TOOLS[];        /* 인자 없는 기본 점검 목록 */

/* ---- LLM 헬퍼 (llm.c) ---- */
struct msg { const char *role; char *content; };
struct llm_reply { char *text, *think; long in, out, ms; int redacted; };  /* redacted: 가린 비밀정보 수 */
extern long g_in_tok, g_out_tok;
extern int g_llm_timeout;                       /* 응답 대기 초 (0 = 기본) */
int  llm_start(void);
void llm_stop(void);
/* 0 정상(마스킹 해제된 응답), -1 오류(err), -2 취소. label은 대기 표시 문구 */
int  llm_request(struct msg *m, int n, int think, const char *label,
                 struct llm_reply *r, char *err, size_t errsz);
void llm_reply_free(struct llm_reply *r);
void llm_set_audit(const char *path);           /* 다음 요청에서 실제로 보낸 내용을 이 파일에 저장 ("" = 끔) */
double llm_cost(long in, long out);

/* ---- 세션 파일 (chat.c) ----
 * ~/.haetae/sessions/<id>.jsonl, 한 줄 = 이벤트 1개, 추가만 한다(append-only).
 * 0번 줄은 헤더(type=session). 압축은 type=compaction 줄을 추가할 뿐 원본은 지우지 않는다. */
struct chat {
    char id[48], path[4096];
    int fd;                               /* 쓰기용, 세션 락 보유 */
    struct json_object **e;               /* e[seq] */
    int n, cap;
};
void chat_init(struct chat *c);
int  chat_create(struct chat *c);             /* 파일 생성 + 헤더 + latest 링크 */
int  chat_load(struct chat *c, const char *id, char *err, size_t errsz);  /* id 또는 "latest" */
void chat_close(struct chat *c);
int  chat_add(struct chat *c, struct json_object *entry);  /* seq·ts를 붙여 한 줄 추가 (없으면 생성) */
int  chat_valid_id(const char *id);
const char *chat_type(struct chat *c, int i);
int  chat_last_compaction(struct chat *c);    /* 인덱스 또는 -1 */
int  chat_is_target(struct chat *c, const char *path);  /* 도구가 보고한 경로인가 (view 허용) */
struct json_object *chat_tool_entry(const char *by, const char *call, int blocked,
                                    const char *reason, long ms, const struct finding_list *fl);
void chat_list_print(int max);
struct json_object *chat_list_json(int max);
struct json_object *chat_read_json(const char *id);   /* 파일 전체를 배열로 (락 없이 읽기) */

/* ---- 보고서·로그 (report.c) ---- 질문 1개의 분석 결과 */
#define MAX_ANALYSIS_STEPS 48
#define MAX_FIXES 8
struct analysis {
    char *question;                       /* 직접 실행이면 NULL */
    char session[48];
    struct finding_list findings;
    char *steps[MAX_ANALYSIS_STEPS];
    int blocked[MAX_ANALYSIS_STEPS];
    int nsteps;
    char risk[8];
    char *summary, *answer;
    char *fixes[MAX_FIXES];
    int nfix;
    long in_tok, out_tok;
    struct json_object *exception;
};
void analysis_free(struct analysis *a);
void analysis_add_step(struct analysis *a, const char *call, int blocked);
void log_event(const char *kind, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
int  report_save(struct analysis *a, char *id, size_t idsz, char *path, size_t pathsz);
int  save_private_json(const char *dir, const char *path, struct json_object *doc);

/* ---- 하네스 (harness.c) ---- */
/* 질문을 세션에 추가하고 에이전트 루프 실행. allow_fix: FIX를 사용자 승인 후 실행(HTTP는 0). 0/-1/-2 */
int harness_ask(struct chat *c, const char *question, struct analysis *a, int allow_fix);
int harness_compact(struct chat *c, int keep_chars, int verbose);  /* 1 압축함, 0 할 것 없음, -1 실패 */
void harness_print_history(struct chat *c);

/* ---- REPL (repl.c) ---- */
int repl_run(const char *resume_id);
int read_line(const char *prompt, char *buf, size_t n);  /* 길이, -1 EOF, -2 Ctrl+C */

/* ---- 웹 백엔드 (http.c) ---- */
int http_serve(int port);

#endif
