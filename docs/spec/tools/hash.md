# tool: hash (우선순위 3)

## 목적
기준선 대비 파일 변경 탐지 (무결성).

## 입력
`hash init <dir>` (사용자만), `hash check <dir>` (사용자·AI)

## 동작
1. 파일마다 `open` → `fstat` → `mmap(PROT_READ)` → FNV-1a 64비트 해시 → `munmap`. (암호학적 해시 아님, 보고서에 한계로 명시)
2. 기준선: `~/.haetae/baseline_<경로해시>.db` 텍스트(`hash\tsize\tmode\tpath`).
   - 쓰기 전 `fcntl(F_SETLKW, F_WRLCK)` 레코드 락, 읽기 전 `F_RDLCK`.
   - 저장은 `mkstemp` → `write` → `fsync` → `rename`.
3. check 판정: 해시 변경 → `MEDIUM`, 모드 변경으로 SUID 추가 → `HIGH`, 새 파일 → `LOW`, 삭제 → `LOW`.

## 시스템 콜
`open`, `fstat`, `mmap`, `munmap`, `fcntl`, `mkstemp`, `fsync`, `rename`

## 완료 기준
- [ ] init 후 파일 1개 수정 → check에 MEDIUM 1건
- [ ] 두 haetae 동시 init 시 락으로 순서 보장
