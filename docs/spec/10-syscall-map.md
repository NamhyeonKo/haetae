# 10. 교안 함수 매핑표

> 보고서 핵심 표. 줄 번호는 12/3 (허니팟 추가 후) 기준 — 코드 수정 시 갱신. `./haetae --trace`로 실행하면 각 호출이 `[trace]`로 보인다.
> 교안 외 함수(socket, fgetpwent, isatty, realpath, sysconf 등)는 넣지 않음. 시연 칸은 캡처 번호를 채운다.

| # | 함수 | 교안 | 기능 | 파일:줄 | 시연 |
|---|---|---|---|---|---|
| 1 | open / read / lseek | W02 p.3, 8 | authlog 끝 2MB만 읽기, wtmp를 `struct utmp` 단위로 끝에서부터 읽기 | src/tools/authlog.c:90, src/tools/logins.c:33 | |
| 2 | dup2 | W02 p.31 | LLM 헬퍼 stdin/stdout을 pipe에 연결 | src/llm.c:44 | |
| 3 | fcntl (F_SETLK / F_SETLKW) | W13 p.9 | 세션 파일 락(두 프로세스 동시 이어쓰기 거부), 감사 로그 락, 기준선 락 | src/chat.c:64, src/report.c:53, src/tools/hash.c:72 | |
| 4 | fsync | W02 p.6 | 보고서·기준선 저장 | src/report.c:82 | |
| 5 | stat / lstat | W03 p.3–4 | 디렉터리 순회(lstat), 경로 검증, cron이 실행하는 파일 권한, authorized_keys 수정시각 | src/util.c:109, src/harness.c (path_ok), src/tools/cron.c, src/tools/ssh.c | |
| 6 | opendir / readdir | W03 p.64 | 디렉터리·/proc 순회, cron.d·sudoers.d·systemd·세션 목록 | src/util.c:95, src/tools/procs.c:28, src/chat.c (chat_list_json) | |
| 7 | readlink | W03 p.53 | /proc/<pid>/exe(삭제된 바이너리), /proc/*/fd의 socket:[inode], latest 링크 | src/tools/procs.c:38, src/tools/net.c:80, src/chat.c:158 | |
| 8 | symlink | W03 p.53 | `sessions/latest` 링크 (임시 이름으로 만들고 rename) | src/chat.c:76 | |
| 9 | rename | W03 p.45 | 보고서·기준선 원자적 저장, latest 링크 원자적 교체 | src/report.c:88 (renameat2, 덮어쓰기 금지), src/chat.c:76 | |
| 10 | unlink | W03 p.45 | 남은 임시 링크 제거 | src/chat.c:74 | |
| 11 | chmod | W03 p.11 | 보고서 0600, FIX 실행(chmod 명령) | src/report.c:87 | |
| 12 | mkdir | W03 p.19 | ~/.haetae, sessions, reports (0700) | src/util.c:142 | |
| 13 | fopen / fgets | W04 p.4, 15 | /proc/net/tcp{,6}, /proc/<pid>/stat(CPU), /etc/shadow | src/tools/net.c:35, src/tools/cpu.c:20, src/tools/users.c:26 | |
| 14 | mkstemp | W04 p.39 | 임시 보고서·기준선 | src/report.c:79 | |
| 15 | getpwent / getpwuid / getpwnam | W04b p.10–11 | 계정 순회(users·ssh·persist), 소유자 이름, nobody | src/util.c:299, src/util.c:152, src/runner.c:94 | |
| 16 | utmp 레코드 (wtmp·btmp) | W04b (로그인 기록) | 원격 root 로그인, 실패 로그인 | src/tools/logins.c:33 | |
| 17 | gethostname | W04b p.27 | 보고서·세션 host | src/report.c:113 | |
| 18 | time / localtime / strftime | W04b p.28, 34–35 | 세션·보고서 id, 시각 표시 | src/report.c:106 | |
| 19 | getenv | W05 p.15 | API 키, 모델명, HAETAE_ROOT | helper/llm_helper.c (api_key), src/util.c:220 | |
| 20 | atexit | W05 p.6 | msg queue 삭제, 터미널 복구, 헬퍼 종료 | src/runner.c:90, src/repl.c, src/main.c | |
| 21 | setrlimit | W05 p.35 | 도구 CPU 10초, 파일 쓰기 0 | src/runner.c:150 | |
| 22 | fork | W06 p.3 | 도구·헬퍼·FIX 실행 | src/runner.c:245, src/llm.c (llm_start) | |
| 23 | execl / execvp | W06 p.43 | 헬퍼 실행, FIX 실행 | src/llm.c:50, src/harness.c:429 | |
| 24 | waitpid | W06 p.21 | 자식 회수, 헬퍼 생존 확인(WNOHANG) | src/runner.c:306, src/llm.c | |
| 25 | _exit | W06 | 도구 자식 종료 | src/runner.c:159 | |
| 26 | setuid | W06 p.53 | root 실행 시 view 자식을 nobody로 | src/runner.c:159 | |
| 27 | sigaction | W09 p.2 | SIGINT 취소, SIGALRM 타임아웃, SIGPIPE 무시 | src/main.c:18 | |
| 28 | kill / alarm | W09 p.4 | 취소·타임아웃 (도구 15초, LLM 40초·생각 모드 75초) | src/runner.c:290, 271 | |
| 29 | tcgetattr / tcsetattr | W09 p.86 | raw 입력, ↑↓ 히스토리, 한글 백스페이스 | src/repl.c:39 | |
| 30 | pthread_create / join / detach | W10 p.4, 16, 20 | 진행률 스피너, HTTP 연결, 비동기 AI 분석 작업 | src/runner.c:265, src/http.c:316 | |
| 31 | pthread_mutex_lock / pthread_sigmask | W10 p.38 | 실행 직렬화(run_mu), 진행 중 세션(state_mu), 시그널 받을 스레드 지정 | src/http.c:53 | |
| 32 | poll | W13 p.37 | stdin + LLM pipe 감시, 0.1초마다 AI 대기 표시 | src/llm.c:384 | |
| 33 | mmap / munmap | W13 p.76–78 | hash 파일 해시, 진행률 공유메모리 | src/tools/hash.c:25, src/runner.c:226 | |
| 34 | pipe | W14 p.7 | LLM 헬퍼 통신 | src/llm.c:36 | |
| 35 | msgget / msgsnd / msgrcv / msgctl | W14 p.51–55 | 도구 자식 → 메인 결과 수집, root일 때 큐 소유자를 nobody로(IPC_SET) | src/runner.c:88, 116, 275, 96 | |
| 36 | shm_open / ftruncate / shm_unlink | W14 p.72–74 | 진행률 공유 | src/runner.c:221 | |
| 37 | sem_open / sem_wait / sem_post / sem_unlink | W14 p.77 | 진행률 동기화 | src/runner.c:232, 176 | |

## 허니팟 추가분

| # | 함수 | 교안 | 기능 | 파일:줄 | 시연 |
|---|---|---|---|---|---|
| 38 | getenv | W05 p.15 | SSH_CONNECTION·SSH_ORIGINAL_COMMAND·SSH_USER_AUTH로 공격자·모드 판별 | src/trap/trap.c:416 | |
| 39 | setrlimit | W05 p.35 | trap CPU 300s·파일 1MB·프로세스 32 제한 | src/trap/trap.c:244 | |
| 40 | sigaction / alarm | W09 | ^C, 연결 끊김(SIGHUP), 10분 유휴 종료, LLM 8초 타임아웃 | src/trap/trap.c:231,461 | |
| 41 | atexit | W05 p.6 | session_end 이벤트 보장 | src/trap/trap.c:428 | |
| 42 | opendir / readdir / lstat | W03 | 미끼 템플릿 복사, 가짜 ls·find (링크 안 따라감) | src/trap/sandbox.c:121, src/trap/builtins.c:82 | |
| 43 | open(O_NOFOLLOW) / read / write / unlink / rename / mkdir | W02–03 | 미끼 폴더 안 cat·echo>·rm·mv·mkdir | src/trap/sandbox.c:101 | |
| 44 | readlink / symlink | W03 p.53 | exec 모드 같은 IP 세션 이어 붙이기 | src/trap/trap.c:185,213 | |
| 45 | tcgetattr / tcsetattr | W09 p.86 | sudo 비밀번호 에코 끄고 수집 | src/trap/trap.c:313 | |
| 46 | fcntl (F_SETLKW) | W13 p.9 | 세션 상태·스풀·jsonl 레코드 락 | src/trap/trap.c:129, src/daemon/haetaed.c:100 | |
| 47 | ftok / msgget / msgsnd(IPC_NOWAIT) / msgrcv | W14 | trap → 데몬 이벤트 전달 | src/trap/trap.c:121, src/daemon/haetaed.c:196 | |
| 48 | umask / fork / setsid / chdir / close / dup | W12 | haetaed 데몬화 | src/daemon/haetaed.c:56 | |
| 49 | fcntl (F_SETLK) | W12 | 데몬 단일 실행 (pid 파일 락) | src/daemon/haetaed.c:74 | |
| 50 | openlog / syslog | W12 | 새 세션·미끼 접근·카나리 사용 경보 | src/daemon/haetaed.c:134 | |
| 51 | pthread_create / join | W10 | msgrcv 수집 스레드 | src/daemon/haetaed.c:422 | |
| 52 | shm_open / ftruncate / mmap / sem_open / sem_wait / sem_post | W14 | 실시간 통계 (데몬 쓰기, CLI 읽기) | src/daemon/haetaed.c:400, src/tools/trap.c:159 | |
| 53 | lseek / read | W02 | auth.log tail로 카나리 계정 로그인 감지 | src/daemon/haetaed.c:340 | |
