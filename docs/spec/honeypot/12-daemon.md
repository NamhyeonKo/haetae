# 12. haetaed (수집 데몬)

## 목적
trap 이벤트를 받아 저장·집계하고 경보를 낸다. W12 데몬 구조 그대로.

## 실행
`sudo ./haetaed [--foreground] [--serve 8787]` / 종료 `kill -TERM $(cat /run/haetaed.pid)`

## 동작
1. 데몬화 (W12 `daemonize`): `umask(0)`, `fork`→`setsid`→SIGHUP 무시→`fork`, `chdir("/")`, fd 닫기, `/dev/null` 연결, `openlog("haetaed", LOG_PID, LOG_DAEMON)`.
2. 단일 실행: `/run/haetaed.pid`에 `fcntl(F_SETLK)` 락 (W12 `already_running`).
3. msg queue 생성 `msgget(ftok(...), IPC_CREAT|0620)` (trap 계정이 쓸 수 있게 그룹 권한).
4. 수신 스레드: `msgrcv` 루프 → 세션별 jsonl에 `fcntl(F_SETLKW)` 후 append → 통계 갱신.
5. 통계: `shm_open("/haetae_stats")` + `ftruncate` + `mmap`, 갱신은 `sem_wait/sem_post`.
6. 스풀 흡수: 시작 시·1분마다 `opendir(spool)` → 데몬 없이 쌓인 파일을 옮김(`rename`).
7. 경보 (`syslog(LOG_WARNING)`):
   - 새 세션 시작, `sudo_pw` 수집, `download` 발생
   - **카나리 사용**: `auth.log`를 주기적으로 tail(open/lseek/read)해 카나리 비번·사용자명이 다른 계정 로그인 시도에 보이면 HIGH
8. 시그널: SIGHUP → 설정 재로드(W12 `reread`), SIGTERM → 정리(`msgctl IPC_RMID`는 하지 않음, trap이 계속 쓸 수 있게) 후 종료.
9. `--serve`: 기존 `http.c`를 스레드로 실행, 아래 API 추가.

## HTTP API 추가
| 경로 | 내용 |
|---|---|
| `GET /api/trap/stats` | 공유메모리 통계 |
| `GET /api/trap/sessions` | 세션 목록 (IP, 시작, 명령 수, AI 의심, 의도) |
| `GET /api/trap/sessions/<id>` | 이벤트 배열 (재생용) |
| `GET /api/trap/live?since=<seq>` | 활성 세션 새 이벤트 (대시보드 폴링, 1초) |

## 시스템 콜
`umask`, `fork`, `setsid`, `chdir`, `close`, `open`, `dup2`, `openlog/syslog`, `fcntl`, `msgget/msgrcv`, `shm_open/ftruncate/mmap`, `sem_open/sem_wait/sem_post`, `pthread_create`, `sigaction`, `opendir`, `rename`, `lseek/read`

## 완료 기준
- [ ] `ps -ef`에서 부모 1, 터미널 없음 확인
- [ ] 두 번째 실행 거부
- [ ] trap 2개 동시 접속 → 이벤트 섞이지 않고 세션별 저장
- [ ] 데몬 재시작 후 스풀 흡수
- [ ] `journalctl -t haetaed`(또는 /var/log/syslog)에 경보
