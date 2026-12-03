/* trap.h — 허니팟 3개 프로그램(haetae-trap, haetaed, haetae)이 공유하는 IPC 계약.
 *
 *   <base>/template/          가짜 파일시스템 원본 (미끼 템플릿)
 *   <base>/profile.conf       가짜 호스트 프로필
 *   <base>/sessions/<id>/     세션별 상태 (root/ = 공격자에게 보이는 가짜 루트)
 *   <base>/spool/<id>.jsonl   데몬이 없을 때 trap이 직접 쓰는 이벤트
 *   <base>/log/<id>.jsonl     데몬이 저장한 이벤트 (append-only)
 *   <base>/haetaed.pid        데몬 단일 실행 락
 * <base> = $HAETAE_TRAP_DIR 또는 /var/lib/haetae
 *
 * ── 이벤트 형식 (JSON 1줄). 쓰는 곳: trap(trap.c·shell.c·risky.c·sandbox.c·ai.c), 데몬(canary_used)
 *    읽는 곳: haetaed.c, tools/trap.c(CLI·HTTP), frontend/src/main.jsx. 필드를 바꾸면 이 표와 읽는 곳을 같이 고친다.
 * 공통        type, session, seq, ts(ISO8601), t(epoch ms), ip
 * session_start  mode(interactive|exec|scp|local), port, user, host, term, client, auth("publickey …"|null), canary
 * cmd         cwd, cmd, engine(builtin|llm|cache|fallback), status, latency_ms, out_bytes, out(앞 1000자),
 *             intent, bait(읽은 미끼 경로|null), risk(download|privesc|exec|lateral|c2|persist|destroy|…|null),
 *             ai(AI 판별 신호 0~3, 세션 누적), gap_ms(입력 줄 사이 간격, 줄의 첫 명령에만)
 * bait        intent(PRESEED|CRED_HUNT|LATERAL|PRIV_ESC|EXFIL), file, canary|null, canary_users, engine
 * intent      intent, engine            (미끼가 없는 의도: RECON, PERSIST, CRYPTO_MINING)
 * ai_signal   signal("policy_probe")
 * sudo_pw     value, cmd|attempt        (공격자가 입력한 비밀번호)
 * download    url, file
 * network     cmd(ssh|nc|telnet|…), host
 * reverse_shell_attempt  cmd, target
 * scp         cmd, upload("C0644 <크기> <이름>"|null)
 * session_end cmds, duration_s, ai, intent      (대화형만. exec 모드는 TRAP_IDLE_SEC 동안 조용하면 끝난 것으로 본다)
 * canary_used user, same_ip, line       (haetaed가 auth.log에서 만든다)
 *
 * AI 판정은 trap이 계산한 ai 값 하나만 쓴다 (데몬·CLI·HTTP·대시보드 공통): ai >= TRAP_AI_SUSPECT */
#ifndef TRAP_H
#define TRAP_H

#include <stdio.h>
#include <stdlib.h>
#include <sys/ipc.h>

#define TRAP_DIR_DEFAULT "/var/lib/haetae"
#define TRAP_MSG_MAX 2048                /* 이벤트 JSON 1줄 최대 (가짜 출력은 잘라서 넣음) */
#define TRAP_SHM "/haetae_stats"
#define TRAP_SEM "/haetae_stats_lock"
#define TRAP_IDLE_SEC 600                /* 이 시간 동안 이벤트가 없으면 세션 비활성 */
#define TRAP_AI_SUSPECT 2                /* AI 판별 신호(0~3) 이 이상이면 AI 에이전트로 판정 */

/* XSI msg queue: key = ftok(<base>, 'T'). mtype 1=이벤트, 2=세션 시작, 3=세션 종료, 99=데몬 종료 신호 */
enum { TRAP_EVENT = 1, TRAP_START = 2, TRAP_END = 3, TRAP_STOP = 99 };
struct trap_msg { long mtype; char json[TRAP_MSG_MAX]; };

/* POSIX shm 통계 (데몬이 쓰고 CLI·HTTP가 sem_wait 후 읽음) */
struct trap_stats {
    int day;                             /* YYYYMMDD, 바뀌면 today 초기화 */
    int active, today, total;
    int cmds, baits, canary, ai_suspect, downloads, sudo_pw;
    char recent[10][48];                 /* 최근 세션 id (0이 최신) */
};

static inline const char *trap_dir(void)
{
    const char *d = getenv("HAETAE_TRAP_DIR");
    return d && *d ? d : TRAP_DIR_DEFAULT;
}

/* 통계 shm·sem 이름은 데이터 폴더마다 다르게: /haetae_stats_<ftok 키>
 * (테스트용 데몬이 실제 데몬의 통계를 덮어쓰지 않게). base는 msg queue와 같은 ftok 기준 폴더 */
static inline void trap_ipc_names(const char *base, char *shm, char *sem, size_t n)
{
    unsigned k = (unsigned)ftok(base, 'T');
    snprintf(shm, n, "%s_%x", TRAP_SHM, k);
    snprintf(sem, n, "%s_%x", TRAP_SEM, k);
}

#endif
