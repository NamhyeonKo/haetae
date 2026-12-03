# tool: ports

## 목적
열려 있는 리스닝 포트 목록화, 흔한 백도어 포트 표시.

## 입력
없음

## 동작
1. `fopen("/proc/net/tcp")`, `/proc/net/tcp6` → `fgets`로 줄 단위.
2. 각 줄: `local_address`(`IP16진:PORT16진`), `st`가 `0A`(LISTEN)인 것만, `uid`, `inode`.
3. 판정:
   - 포트 4444, 1337, 31337, 6666–6669 → `HIGH`
   - `0.0.0.0`/`::`(외부 공개) + 1024 이상 + 잘 알려진 서비스(22, 80, 443, 3306, 5432, 8080 등) 아님 → `MEDIUM`
   - 그 외 → `INFO`
4. (선택) inode로 `/proc/*/fd` 링크 `socket:[inode]` 검색해 프로세스 이름 표시. 시간 부족 시 생략.

## 시스템 콜
`fopen`, `fgets`, `sscanf`, `getpwuid`, (선택) `opendir`, `readlink`

## 완료 기준
- [ ] `nc -l 4444` 실행 시 HIGH
- [ ] 22번(sshd)은 INFO
