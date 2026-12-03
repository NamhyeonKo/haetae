# tool: recent
사고 조사의 기본 "언제 무엇이 바뀌었나" 타임라인.
- `recent [시간=24] [dir]`. dir 없으면 `/etc /usr/bin /usr/sbin /usr/local/{bin,sbin} /root /home /tmp /var/tmp /dev/shm /opt`
- mtime(내용 변경)과 ctime(메타데이터 변경, 사용자가 되돌릴 수 없음) 중 최근 것을 기준으로 최신순 40개
- **ctime이 mtime보다 하루 이상 늦고 최근 → MEDIUM "시각 조작 의심"** (`touch -d`로 mtime만 옛날로 바꾼 흔적)
- 임시폴더의 실행 파일 → HIGH, `/etc`·bin·lib → MEDIUM, 홈 → LOW. 해태 자신의 `~/.haetae`는 제외
