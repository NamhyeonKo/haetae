# tool: perm

## 목적
누구나 쓸 수 있는(world-writable) 파일·디렉터리 탐지. 실행 스크립트가 world-writable이면 다른 사용자가 코드를 바꿔치기할 수 있음.

## 입력
`perm <절대경로 디렉터리>`

## 동작
1. 재귀 순회 + `lstat`.
2. 판정:
   - 일반 파일 `S_IWOTH` + 실행 비트(`S_IXUSR|S_IXGRP|S_IXOTH`) → `HIGH`
   - 일반 파일 `S_IWOTH` → `MEDIUM`
   - 디렉터리 `S_IWOTH`이고 sticky(`S_ISVTX`) 없음 → `MEDIUM` (`/tmp`처럼 sticky 있으면 제외)
   - 모드 `0777` → 설명에 "777" 명시
3. 설명 끝에 수정 예: `fix: chmod o-w <경로>` (하네스 FIX 제안 근거로 사용).

## 시스템 콜
`opendir`, `readdir`, `lstat`, `getpwuid`

## 완료 기준
- [ ] demo의 777 스크립트 → HIGH
- [ ] `/tmp`는 sticky라 미탐지
