# tool: authlog

## 목적
SSH 등 인증 로그에서 무차별 대입과 "실패 다수 후 성공"(침입 성공 가능성) 탐지.

## 입력
`authlog [시간]` (기본 24, 1–168). 로그 경로는 `--log` 옵션, 기본 `/var/log/auth.log`.

## 동작
1. `open` → `fstat`으로 크기 확인 → 끝에서부터 최대 2MB만 `lseek` 후 `read` (큰 로그 대비).
2. 줄 단위 파싱. 대상 패턴:
   - `Failed password for (invalid user )?<user> from <ip>`
   - `Accepted (password|publickey) for <user> from <ip>`
3. 시각 파싱: Ubuntu 24.04 rsyslog는 **RFC3339 형식**(`2026-12-01T10:00:00.123456+09:00`)일 수 있고, 예전 형식(`Dec  1 10:00:00`)도 있음 → **둘 다 지원**. 실제 서버 형식은 구현 전 확인. 기준 시각은 `time()`.
4. IP별 집계:
   - 실패 ≥ 20 → `MEDIUM` (무차별 대입)
   - 실패 ≥ 5 **후 같은 IP 성공** → `HIGH`
   - invalid user 시도 다수 → 설명에 상위 계정 3개
5. 권한 없으면(`EACCES`) `INFO ... permission denied (sudo 또는 --log 사용)`.

## 시스템 콜
`open`, `fstat`, `lseek`, `read`, `close`, `time`, `mktime`/`strptime`

## 완료 기준
- [ ] demo 로그(실패 50 + 성공 1) → HIGH 1건
- [ ] 두 시각 형식 모두 파싱
- [ ] 100MB 로그에서도 1초 내 (끝 2MB만 읽음)
