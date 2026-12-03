# 05. 점검 도구 공통

- 함수 형태: `int tool_<name>(int argc, char **argv, emit_fn emit);` — 발견 1건마다 `emit(level, tool, target, desc)`. 실행기(04)가 emit을 `msgsnd`로 연결.
- **모두 읽기 전용.** 시스템을 바꾸지 않는다 (예외: `hash init`은 기준선 파일을 쓰며 사용자만 실행 가능). LLM은 이 도구들로 "읽고 점검"만 하고, 변경은 FIX로 제안 → 사용자 승인.
- 반환: 0 정상, -1 실패(`errno` 유지). 발견 0건이면 실행기가 `INFO\t<tool>\t-\tno issues`.
- 심볼릭 링크는 따라가지 않음 (`lstat`). 디렉터리 순회 깊이 최대 8, 파일 최대 100,000개.
- **시연용 가짜 루트**: `HAETAE_ROOT=demo/root` 이면 chroot처럼 **절대경로 전체가 가짜 루트 기준**이다.
  - 도구가 읽는 `/etc/...`, `/var/log/...`, 홈 디렉터리 → `demo/root/...` (`sys_path()`)
  - 경로 인자(`perm /opt`, `view /opt/backup.sh`, `hash check /opt`, FIX의 `chmod … /opt/backup.sh`)도 `demo/root/opt…`로 바꿔 실행 (`arg_path()`)
  - 결과에 나오는 경로에서는 `demo/root` 접두사를 뗀다 (`strip_root()`, 자식의 emit에서 한 번) → AI는 하나의 경로 체계만 본다
  - `/proc` 기반 도구(procs, cpu, ports, conns)는 실제 시스템. FIX `usermod`는 실제 계정을 바꾸므로 시연 모드에서는 표시만. "root 소유" 검사는 생략
  - 12/1 실제 API 시나리오 테스트에서 경로 체계가 섞여 AI가 `perm /opt`로 진짜 /opt를 점검하던 오답을 발견해 통일함
- 침해 사고 조사 순서: **침입 → 실행 → 지속 → 통신 → 변경** (시스템 프롬프트에도 힌트로 들어감).

| 단계 | 도구 | 보는 것 | 교안 함수 | 스펙 |
|---|---|---|---|---|
| 침입 | `authlog [시간]` | SSH 무차별 대입, 실패 후 성공 | open, fstat, lseek, read | [authlog.md](authlog.md) |
| 침입 | `logins [시간]` | wtmp·btmp (`struct utmp`), 원격 root 로그인 | open, lseek, read | [logins.md](logins.md) |
| 침입·지속 | `ssh` | sshd 설정, authorized_keys | opendir, stat, getpwent | [ssh.md](ssh.md) |
| 지속 | `users` | UID 0, 로그인 가능한 시스템 계정, 빈 비밀번호(shadow) | getpwent, fopen/fgets | [users.md](users.md) |
| 실행 | `procs` | 삭제된 바이너리, /tmp 실행 | opendir, readlink, stat | [procs.md](procs.md) |
| 실행 | `cpu` | CPU 과다 사용(코인 채굴기) | opendir, fopen/fgets(/proc/pid/stat) ×2 | [cpu.md](cpu.md) |
| 지속 | `cron` | 예약 작업, 실행 파일 권한, 의심 명령 | opendir, stat, open/read | [cron.md](cron.md) |
| 지속 | `persist` | ld.so.preload, rc.local, systemd 서비스, 쉘 초기화 | opendir, lstat, open/read | [persist.md](persist.md) |
| 권한 상승 | `sudoers` | NOPASSWD, 쉘 탈출 명령, 쓰기 가능한 sudoers | opendir, stat, open/read | [sudoers.md](sudoers.md) |
| 권한 상승 | `suid <dir>` | SUID/SGID 파일 | opendir, lstat, getpwuid, strftime | [suid.md](suid.md) |
| 권한 상승 | `perm <dir>` | world-writable | opendir, lstat | [perm.md](perm.md) |
| 통신 | `ports` | LISTEN 포트 | fopen/fgets(/proc/net/tcp), readlink | [ports.md](ports.md) |
| 통신 | `conns` | ESTABLISHED 연결, 리버스 쉘 | fopen/fgets, readlink(/proc/*/fd) | [conns.md](conns.md) |
| 변경 | `recent [시간] [dir]` | 최근 바뀐 파일, mtime/ctime 불일치 | opendir, lstat, time | [recent.md](recent.md) |
| 변경 | `hash <check\|init> <dir>` | 기준선 대비 변경 | open, mmap, fcntl, mkstemp, rename | [hash.md](hash.md) |
| 확인 | `view <file>` | 파일 앞 3KB (AI는 보고된 파일만, 비밀정보 파일 제외) | open, fstat, read | 03-harness |
| 조합 | `filter <도구\|all> [레벨] [키워드] [top N]` | 이번 세션의 이전 결과 걸러 보기 (시스템 접근 없음) | (세션 파일만) | 03-harness |
| 조합 | `count <도구\|all> [level\|target\|tool]` | 이전 결과 기준별 개수 | (세션 파일만) | 03-harness |

공통 의심 명령 패턴(`suspicious_cmd`, util.c): `/dev/tcp/`, `bash -i`, `nc -e`, `curl|sh`, `wget|sh`, `base64 -d`, 파이썬 소켓, `LD_PRELOAD=`, `chmod +s`, `/dev/shm/` — cron·persist가 같이 쓴다.
