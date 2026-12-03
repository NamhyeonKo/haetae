# 04. 도구 실행기

## 목적
점검 도구를 **자식 프로세스로 격리** 실행하고 결과를 메인으로 모은다. 직접 명령(01)·AI(03)·HTTP(07)가 모두 이 함수를 쓴다.

## 인터페이스
```c
int run_tool(const char *name, int argc, char **argv, struct finding_list *out);
int run_tools_parallel(struct tool_req *reqs, int n, struct finding_list *out); // AI가 여러 개 요청할 때 / "/scan all"
```

## 동작
1. 시작 시 1회: `msgget(IPC_PRIVATE, 0600)` 메시지 큐 생성, `atexit`에서 `msgctl(IPC_RMID)`.
2. 도구마다 `fork`:
   - 자식: `setrlimit(RLIMIT_CPU, 10초)`, `setrlimit(RLIMIT_FSIZE, 0)`(파일 쓰기 금지), root로 실행 중이고 도구가 root 불필요하면(users, view) `setuid(nobody)`. 이때 msg queue 소유자를 nobody로 `msgctl(IPC_SET)` 해 둬야 자식이 `msgsnd` 가능(`getpwnam("nobody")`).
   - 자식은 발견 1건씩 `msgsnd` (mtype = 자식 pid, 본문 = 공통 결과 1줄, 최대 512B). 끝에 `__DONE__` 전송 후 `_exit(0)`.
3. 부모: `msgrcv`로 수집 → `__DONE__` 개수 = 자식 수면 종료. `waitpid`로 회수.
4. 타임아웃: 부모 `alarm(15)` → SIGALRM 시 남은 자식 `kill(SIGKILL)`, 결과에 `INFO\t<도구>\t-\ttimeout` 추가.
5. 진행률 (병렬일 때): POSIX 공유메모리 `/haetae_<pid>`(`shm_open`+`ftruncate`+`mmap`)에 `done/total`, 자식이 끝날 때 `sem_wait`→`done++`→`sem_post`. 메인 스피너 스레드(`pthread_create`)가 읽어 `[3/7] 점검 중...` 표시. 종료 시 `shm_unlink`, `sem_unlink`.

## 시스템 콜
`fork`, `waitpid`, `_exit`, `setrlimit`, `setuid`, `getpwnam`, `msgget/msgsnd/msgrcv/msgctl`, `alarm`, `kill`, `sigaction`, `shm_open`, `ftruncate`, `mmap`, `sem_open/sem_wait/sem_post`, `pthread_create/join`, `pthread_mutex_lock`

## 완료 기준
- [ ] 도구 하나 실행 결과가 직접 실행과 동일
- [ ] 7개 병렬 실행 + 진행률 표시
- [ ] 일부러 무한루프 도구 → 15초 후 timeout, CLI 정상
- [ ] 종료 후 `ipcs -q`, `/dev/shm`에 잔여 자원 없음
