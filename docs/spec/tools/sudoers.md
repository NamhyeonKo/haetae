# tool: sudoers
- `/etc/sudoers`, `/etc/sudoers.d/*` (sudo처럼 `.`·`~`가 든 이름은 무시). root만 읽을 수 있으므로 일반 사용자 실행 시 INFO 안내
- 판정: 파일이 그룹/기타 쓰기 가능·root 소유 아님 → HIGH / `NOPASSWD: ALL` → HIGH / NOPASSWD + 쉘 탈출 가능 명령(find, vi, less, awk, python, tar, env… GTFOBins) → HIGH / 그 외 NOPASSWD → MEDIUM / `Defaults !authenticate` → HIGH / 비밀번호 필요한 ALL 권한(root·%sudo 제외) → LOW
- 완료 기준: demo `backup … NOPASSWD: /usr/bin/find` HIGH, `deploy … NOPASSWD: ALL` HIGH
