# 해태 허니팟 확장 (12/03 방향 전환)

> "AI로 해킹하는 시대, AI로 속이고 잡는다." 미끼 계정에 들어온 공격자(사람·AI 에이전트)를 LLM이 만든 가짜 환경에 붙잡아 두고, 행동을 수집·분석해 대응한다.
> `/exception`은 이번 방향에서 제외(코드는 유지, 발표·보고서에서 빼도 됨).

## 구성 4개

| 실행파일 | 역할 | 스펙 | 순서 |
|---|---|---|---|
| `haetae-trap` | 미끼 계정의 **로그인 쉘**. 가짜 쉘, 미끼 파일, 이벤트 송신 | [11-trap.md](11-trap.md) | 1 |
| `haetaed` | **수집 데몬**. 이벤트 저장, 실시간 통계, 알림 | [12-daemon.md](12-daemon.md) | 2 |
| `haetae` | 기존 **분석 CLI**. 공격 세션 분석 도구 추가, 대응 FIX | [13-cli.md](13-cli.md) | 3 |
| `frontend/` | React 대시보드. 실시간 세션 재생 | [14-dashboard.md](14-dashboard.md) | 4 |

## 전체 흐름
```
 공격자 (사람 또는 AI 에이전트)
   │  ssh backup@server   ← 진짜 sshd가 프로토콜 처리 (소켓 구현 불필요)
   ▼
 ① haetae-trap (backup 계정의 로그인 쉘, 권한 없는 사용자로 실행)
    ├ 가짜 쉘: 미끼 디렉터리를 opendir/stat으로 보여줌, 명령은 절대 실제 실행하지 않음
    ├ 모르는 명령 → llm_helper(pipe)로 그럴듯한 출력 생성
    ├ 의도 추정 → 미끼 파일(카나리 자격증명) 생성
    └ 명령 1개 = 이벤트 1개 ──XSI msg queue──▶
 ② haetaed (데몬, root 또는 haetae 전용 계정)
    ├ msgrcv → ~/.haetae/trap/<session>.jsonl 저장 (레코드 락)
    ├ 통계 → POSIX 공유메모리 + 세마포어
    ├ 카나리 사용 감지 → syslog 경보
    └ 대시보드용 HTTP (--serve 코드 재사용)
 ③ haetae CLI: "방금 들어온 공격자 분석해줘"
    ├ 새 도구 trap_sessions / trap_replay / trap_stats (읽기 전용)
    └ ANSWER: 공격 단계, AI 공격자 여부, IOC, FIX(IP 차단·계정 잠금, 승인 후 실행)
 ④ React: 세션 목록, 명령 타임라인 재생, AI 판정 배지
```

## IPC 계약 (세 프로그램 공통, `include/trap.h`)
| 채널 | 방향 | 내용 |
|---|---|---|
| XSI msg queue, `ftok("/var/lib/haetae", 'T')` | trap → daemon | `struct trap_msg { long mtype; char json[1900]; }` (mtype 1=이벤트, 2=세션 시작, 3=세션 종료) |
| POSIX shm `/haetae_stats` + sem `/haetae_stats_lock` | daemon → CLI·HTTP | 활성 세션 수, 오늘 세션 수, 카나리 사용 수, 최근 10개 세션 id |
| 파일 `~/.haetae/trap/<session>.jsonl` | daemon → CLI | 이벤트 원본 (append-only) |
| 폴백 | trap 단독 | 데몬이 없으면(`msgget` 실패) trap이 `/var/lib/haetae/spool/<session>.jsonl`에 직접 기록 |

## 안전 원칙 (발표·보고서에 명시)
1. trap은 **공격자 입력을 어떤 경우에도 exec하지 않는다**. `fork`는 llm_helper 실행에만.
2. trap은 권한 없는 미끼 계정으로 실행, `setrlimit`으로 CPU·파일 크기·프로세스 수 제한.
3. 미끼 디렉터리 밖 경로 접근 차단 (`..`, 절대경로를 가짜 루트 안으로 변환).
4. 네트워크 명령(wget, curl, nc, ssh)은 URL·호스트만 기록하고 가짜 출력.
5. 해킹백(공격자 시스템 공격)은 하지 않는다. AI 에이전트 판별 문구만 사용.

## 구현하며 바뀐 점 (12/03)
- 데이터 폴더 구조: `<base>/template`, `profile.conf`, `sessions/<id>/root`, `spool/`, `log/` (`include/trap.h` 머리말). 이벤트 로그는 `~/.haetae/trap` 대신 `<base>/log`.
- msg queue 메시지 크기 1900 → 2048(`TRAP_MSG_MAX`), 권한 0622(미끼 계정이 그룹 설정 없이 송신).
- pid 파일은 `/run/haetaed.pid` 대신 `<base>/haetaed.pid`.
- HTTP API `/api/trap/{stats,sessions,sessions/<id>}`는 데몬이 아니라 기존 `haetae --serve`에 추가(AI 분석 `/api/ask`와 한 서버). `/api/trap/live`는 세션 1초 폴링으로 대체.
- exec 모드(`ssh host 'cmd'`)는 같은 IP가 10분 안에 다시 오면 같은 세션·같은 미끼 폴더를 이어 쓴다 (AI 에이전트의 연속 명령을 한 세션으로 분석).
- AI 판별 신호 3개(판별 문구 반응, 입력 간격 변동계수<0.35, 2>/dev/null·체인 반복)는 trap이 계산해 이벤트 `ai`(0~3)로 보낸다.
- 대시보드(14): 분석 화면 옆 "🍯 허니팟" 탭 (지표 2초, 세션 목록 2초, 선택 세션 1초 폴링, AI 분석 버튼은 /api/ask).
- 가짜 쉘은 에이전트가 자주 쓰는 문법을 C로 직접 처리한다: `; && || |`, 리다이렉트, `for…done`, `if…fi`, `{ }`, `!`, `[ ]`/`test`, 변수 대입·`$VAR`(실행 시 확장), `~`, glob,
  `find -name/-iname/-o/-maxdepth/-exec`, `grep` 정규식(-E/-F/-r/-l/-H/-o/-c…). LLM은 `while`·`case`·`$( )`와 미끼 폴더에 없는 시스템 경로만 맡는다.
  LLM 프롬프트에는 현재 시각·부팅 시각과 미끼 폴더의 실제 파일 목록을 넣고, 역할을 벗어난 거부 응답은 폴백으로 처리한다 (근거: [실측](../../honeypot-bench.md)).
- Ubuntu에는 시스템 계정 `backup`(uid 34, 홈 /var/backups)이 이미 있다. `trap-install`은 이 계정의 홈을 /home/backup으로 옮기고 쉘을 trap으로 바꾼다.
- 공격 에이전트(`lab/ai-attacker`)만 `-DHAETAE_LLM_RAW` 빌드로 비밀정보 가림을 끈다 (전역 스위치가 아니라 컴파일 단위라 다른 바이너리에서 켜질 수 없음) (미끼 값이 가짜라 가릴 것이 없고, 가리면 "속는지" 실측이 왜곡됨).
