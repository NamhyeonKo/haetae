# 13. haetae CLI 확장

## 추가 도구 (읽기 전용, 하네스 허용 목록에 추가)
| 도구 | 인자 | 출력 |
|---|---|---|
| `trap_sessions` | `[시간]` (기본 24) | 세션별 1줄: IP, 체류 시간, 명령 수, 미끼 접근 수, AI 신호 개수 |
| `trap_replay` | `<session>` | 명령 타임라인 (최대 4KB, 앞뒤 요약) |
| `trap_stats` | 없음 | 공유메모리 통계 (`sem_wait`로 일관 읽기) |
| `trap_iocs` | `<session>` | IP, 다운로드 URL, 입력 비번, 카나리 값 목록 |

## 분석 질문 예
```
haetae> 오늘 들어온 공격자 분석해줘
 ▸ CALL trap_sessions 24
 ▸ CALL trap_replay 20261203-104500-4321
 ▸ CALL trap_iocs 20261203-104500-4321
 ANSWER
 RISK: HIGH
 SUMMARY: 203.0.113.7이 약한 비번으로 침투, 자격증명 탐색 후 가짜 .env 탈취, 마이너 설치 시도
 FINDINGS: - 공격 단계: 정찰 → 자격증명 탐색 → 지속성(cron) → 다운로드
           - AI 에이전트 가능성 높음: 판별 문구 반응, 명령 간격 0.8~1.1초로 일정
 FIX: block-ip 203.0.113.7
```
- 공격 단계는 MITRE ATT&CK 전술 이름으로 정리하도록 시스템 프롬프트에 추가.

## FIX 확장 (SOAR 축소판, 승인 필수)
| FIX | 실행 |
|---|---|
| `block-ip <ip>` | `iptables -I INPUT -s <ip> -j DROP` (fork+execvp, root 필요) |
| `lock-user <user>` | `usermod -L <user>` |
| `kill-session <session>` | 해당 trap 프로세스에 `kill(SIGTERM)` |
- 형식이 정확할 때만, `[y/N]` 승인 후 실행. 기존 FIX 검증 코드 재사용.

## 완료 기준
- [ ] 데몬이 저장한 세션을 도구 4개로 조회
- [ ] 질문 1개로 공격 단계·AI 판정·IOC·FIX가 나옴
- [ ] `block-ip` 승인 후 해당 IP ssh 차단 확인
