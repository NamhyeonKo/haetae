# tool: suid

## 목적
SUID/SGID 비트가 붙은 파일을 찾고, 알려진 정상 목록 밖이면 위험으로 표시. (SUID 쉘 복사본은 대표적 권한 상승 백도어)

## 입력
`suid <절대경로 디렉터리>`

## 동작
1. `opendir`/`readdir`로 재귀 순회, 각 항목 `lstat`.
2. 일반 파일이고 `st_mode & S_ISUID` 또는 `S_ISGID`면 후보.
3. 판정:
   - 정상 목록(`/usr/bin/passwd`, `/usr/bin/sudo`, `/usr/bin/su`, `/usr/bin/mount`, `/usr/bin/umount`, `/usr/bin/chsh`, `/usr/bin/chfn`, `/usr/bin/newgrp`, `/usr/bin/gpasswd`, …) → `INFO`
   - 목록 밖 + 소유자 root + SUID → `HIGH`
   - 목록 밖 + `/tmp`, `/var/tmp`, `/dev/shm`, `/home` 아래 → `HIGH`
   - 그 외 → `MEDIUM`
4. 설명에 모드(8진수), 소유자(`getpwuid`), 수정시각(`strftime`) 포함.

## 시스템 콜
`opendir`, `readdir`, `closedir`, `lstat`, `getpwuid`, `localtime`, `strftime`

## 완료 기준
- [ ] `/usr/bin`에서 passwd·sudo가 INFO로 나옴
- [ ] demo 폴더의 SUID bash 복사본이 HIGH
- [ ] 권한 없는 디렉터리는 건너뛰고 계속 (`EACCES`)
