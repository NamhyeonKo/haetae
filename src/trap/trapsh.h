/* trapsh.h — haetae-trap 내부 선언
 *   trap.c     진입 모드, 세션 상태, 이벤트 송신(msgsnd/스풀), 입력, 출력 버퍼
 *   shell.c    토큰화·실행기 (목록, &&/||, { }, if, for, 파이프, 리다이렉트)
 *   builtins.c 흉내 명령 (ls, cat, grep, find …)과 명령 표
 *   risky.c    위험 명령 흉내 (wget, sudo, ./x, nc, 리버스 쉘 …)
 *   sandbox.c  경로 샌드박스, 미끼 폴더 입출력, 템플릿 복사
 *   ai.c       LLM 출력·캐시·상한, 의도 분류·적응형 미끼, 히스토리 */
#ifndef TRAPSH_H
#define TRAPSH_H

#include "haetae.h"
#include "trap.h"

#include <limits.h>

struct json_object;

/* 세션 상태. exec 모드(ssh host 'cmd')는 같은 IP가 10분 안에 다시 오면 같은 세션을 이어 쓴다 */
struct tsess {
    char id[48], ip[64], port[8], mode[12];
    char dir[PATH_MAX], root[PATH_MAX];   /* <base>/sessions/<id>, 그 아래 root/ (가짜 루트) */
    char cwd[1024];                       /* 공격자에게 보이는 경로 */
    char canary[8];                       /* 세션 해시 6자리 */
    char intent[16];
    int seq, ncmd, nllm, baits;           /* baits: 이미 깐 의도 비트 */
    int probe, form, gn;                  /* AI 판별 신호: 판별 문구 반응, 기계적 명령 형태, 간격 표본 수 */
    double gsum, gsq;                     /* 명령 간격(ms) 합, 제곱합 */
    long last_ms;                         /* 마지막 출력이 끝난 시각 (epoch ms) */
    long cur_gap;                         /* 이번 줄의 입력 간격 (첫 cmd 이벤트에만, -1 = 없음) */
    int tty, no_llm, state_fd;
    long start;
};
extern struct tsess S;

/* 출력 버퍼: 명령 출력은 여기에 모았다가 파이프·리다이렉트·이벤트에 쓰고 마지막에 화면으로.
 * O = stdout 몫, E = stderr 몫 (2>/dev/null이면 버림, 2>&1이면 O로) */
struct obuf { char *p; size_t n, cap; };
extern struct obuf O, E;
void buf_add(struct obuf *b, const char *s, size_t n);
void out_add(const char *s, size_t n);                  /* = buf_add(&O, …) */
void outf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void errf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* 명령 1개(파이프라인)의 부가 정보 → cmd 이벤트 */
struct cmdinfo { const char *engine; char bait[256]; const char *risk; };
extern struct cmdinfo CI;

/* trap.c */
long now_ms(void);
struct json_object *ev_new(const char *type);
void ev_send(struct json_object *o, long mtype);
const char *prof(const char *key);              /* profile.conf 값, 없으면 "" */
int  prof_list(const char *key, const char **v, int max);   /* 같은 키 여러 줄 */
int  ai_signals(void);
int  trap_read(char *buf, size_t n, int echo);  /* 한 줄 입력 (echo=0: sudo 비밀번호처럼 에코 끔) */

/* sandbox.c — 인자 fake = 공격자에게 보이는 절대경로 */
int  fake_norm(const char *in, char *out, size_t n);        /* 가짜 절대경로로 정규화 ('..'은 / 에서 멈춤) */
const char *real_of(const char *fake, char *buf, size_t n);
int  under(const char *p, const char *dir);
int  writable(const char *fake);                /* 미끼 계정이 쓸 수 있는 곳 (홈, /tmp …) */
int  denied(const char *fake);                  /* /root, /etc/shadow … */
int  system_area(const char *fake);             /* /usr, /proc … (없으면 LLM이 지어냄) */
const char *owner_of(const char *fake);
int  f_lstat(const char *fake, struct stat *st);
char *f_read(const char *fake, size_t *len);    /* 카나리 파일이면 CI.bait, agent-policy면 판별 신호 */
int  f_write(const char *fake, const char *data, size_t n, int append);
int  copy_template(const char *src, const char *dst);

/* shell.c */
int  run_line(const char *line);                /* 한 줄 처리 (명령마다 이벤트), 1 = exit */
int  can_llm(void);
const char *var_value(const char *name, char *buf, size_t n);
void ev_cmd(const char *text, const char *cwd0, long t0, int status);
void flush_out(void);

/* builtins.c, risky.c — 흉내 명령: (argc, argv, 파이프 입력) → 종료 코드, 출력은 O·E에 */
#define BI_LLM (-100)                           /* 이 명령은 LLM이 만들어야 그럴듯함 */
#define BI_EXIT (-200)                          /* exit / logout */
#define MAXA 64
typedef int (*bfn)(int ac, char **av, const char *in, size_t inl);
bfn  find_builtin(const char *name);            /* 경로(./x)면 b_execpath, 모르면 NULL */
int  b_true(int ac, char **av, const char *in, size_t inl);
int  b_wget(int, char **, const char *, size_t);
int  b_curl(int, char **, const char *, size_t);
int  b_sudo(int, char **, const char *, size_t);
int  b_su(int, char **, const char *, size_t);
int  b_chmod(int, char **, const char *, size_t);
int  b_execpath(int, char **, const char *, size_t);
int  b_sh(int, char **, const char *, size_t);
int  b_net(int, char **, const char *, size_t);
int  b_crontab(int, char **, const char *, size_t);
int  b_apt(int, char **, const char *, size_t);
int  special(const char *line);                 /* 리버스 쉘·포크 폭탄 줄 흉내, 1 = 처리함 */

/* ai.c */
int  llm_output(const char *cmd, char *engine_out);   /* 출력은 O에, 0 성공 / -1 폴백 필요 */
void bait_maybe(void);                          /* 5개 명령마다 의도 분류 → 미끼 생성 */
void hist_append(const char *cmd);
int  hist_recent(char *buf, size_t n, int max);

#endif
