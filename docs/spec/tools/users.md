# tool: users

## 목적
계정 설정 이상 탐지: 숨은 root 계정, 로그인 가능한 시스템 계정.

## 입력
없음

## 동작
1. `setpwent` → `getpwent` 반복 → `endpwent`.
2. 판정:
   - `pw_uid == 0`이고 이름이 `root` 아님 → `HIGH` (숨은 root)
   - `pw_uid < 1000`(시스템 계정)인데 쉘이 `/bin/bash`, `/bin/sh`, `/usr/bin/bash`, `/bin/zsh` → `MEDIUM`
   - 홈 디렉터리가 존재하고(`stat`) world-writable → `MEDIUM`
   - 일반 계정 목록 → `INFO` (계정 수만 요약)
3. `/etc/shadow`는 root 권한 필요하므로 이번 범위에서 제외.

## 시스템 콜
`setpwent`, `getpwent`, `endpwent`, `stat`

## 완료 기준
- [ ] 정상 서버에서 HIGH 0건
- [ ] demo: 테스트용 passwd 파일 경로 옵션(`HAETAE_PASSWD`)으로 uid 0 계정 탐지 (`fgetpwent` 사용, 실제 /etc/passwd 안 건드림. `fgetpwent`는 교안 외라 카운트 제외)
