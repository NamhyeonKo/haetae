# tool: procs

## 목적
악성 프로세스의 흔한 흔적 탐지: 실행 후 지워진 바이너리, 임시 폴더에서 실행된 프로세스.

## 입력
없음

## 동작
1. `opendir("/proc")`, 숫자 이름만 PID로.
2. `readlink("/proc/<pid>/exe")`:
   - 결과가 ` (deleted)`로 끝남 → `HIGH` (실행 중 바이너리 삭제)
   - `/tmp/`, `/var/tmp/`, `/dev/shm/`로 시작 → `HIGH`
   - `EACCES`(다른 사용자 프로세스, 비root) → 건너뜀, 마지막에 `INFO 건너뛴 프로세스 N개`
3. 설명: pid, 실행 경로, 명령줄(`/proc/<pid>/cmdline`, NUL을 공백으로), 소유자(`/proc/<pid>` `stat` → `getpwuid`).

## 시스템 콜
`opendir`, `readdir`, `readlink`, `open`, `read`, `stat`, `getpwuid`

## 완료 기준
- [ ] demo: `/tmp`에 복사한 sleep 실행 후 삭제 → HIGH 2건(삭제됨 + /tmp 실행)
- [ ] 일반 사용자 실행 시 권한 오류로 죽지 않음
