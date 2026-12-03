# tool: logins
`auth.log`가 회전·삭제돼도 남는 로그인 기록.
- `/var/log/wtmp`를 `struct utmp` 크기로 **끝에서부터** `lseek`+`read` (최신 기록이 뒤에 있음). `USER_PROCESS`만, 최근 N시간(기본 168), 최대 30건
  - 원격 root 로그인(ut_host 있음) → MEDIUM, 나머지 INFO
- `/var/log/btmp`(실패, root만): IP별 20회 이상 → MEDIUM
- 시연: `demo/mkwtmp.c`가 가짜 wtmp를 만든다 (deploy·root가 203.0.113.7에서 로그인)
