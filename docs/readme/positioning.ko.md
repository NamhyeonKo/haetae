# 포지셔닝: Haetae가 다른 점

> English: [../positioning.md](../positioning.md)

## 한 문장

**LLM은 공격자를 마주하지 않는다. 비용은 공격자의 AI가 치르고, 방어자의 AI는 뒤에서 읽기 전용으로 일한다.**

## 관련 사례 (2026년 12월 기준)

| 프로젝트 | 공격자 앞에서 응답하는 것 | AI 공격자 탐지 | 공격자에게 비용 부과 | 방어자 쪽 분석 | 형태 |
|---|---|---|---|---|---|
| [Beelzebub](https://github.com/beelzebub-labs/beelzebub) | LLM이 SSH/HTTP 응답을 전부 생성 | — | — | — | Go 프레임워크, 자체 SSH 서버 |
| [shelLM](https://github.com/stratosphereips/shelLM) ([논문](https://arxiv.org/abs/2309.00155)) | LLM이 셸 출력 생성 | — | — | — | 연구 프로토타입 |
| [LLMHoney](https://arxiv.org/abs/2509.01463) | 사전 기반 가상 파일시스템 + LLM 폴백 | — | — | — | AsyncSSH 서버 |
| [LLM Honeypot](https://arxiv.org/abs/2409.08234), [HoneyGPT](https://www.cse.psu.edu/~sxz16/papers/HoneyGPT.pdf) | 파인튜닝/프롬프트한 LLM | — | — | — | 연구 |
| [DECEIVE](https://www.splunk.com/en_us/blog/security/deceive-ai-honeypot-concept.html) (Splunk) | LLM이 시스템 전체를 흉내 | — | — | 세션 요약 | 개념 증명 |
| [LLM Agent Honeypot](https://arxiv.org/abs/2410.13919) (Palisade) | Cowrie (정적) | 프롬프트 인젝션 + 타이밍 | — | — | 인터넷 규모 측정 |
| [AgentTrap](https://arxiv.org/abs/2610.02869), [Gingerbread House](https://arxiv.org/abs/2611.07611), [aitarpit](https://github.com/rbidou/aitarpit) | 상태를 가진 미끼 | 있음 | 지연·우회·허니토큰 | — | 연구, 웹 중심 |
| KISA 편람: 쿤텍 테라그리드, 앰진 Cyberflare | 엔터프라이즈 기만 네트워크 | AI 특화 아님 | — | XDR / CTI | 상용 어플라이언스 |
| **Haetae** | **진짜 OpenSSH 뒤의 결정론적 C 셸** | **신호 3개 + 판별 문구** | **AI 판정 후 tarpit** | **허용목록 읽기 전용 도구만 쓰는 LLM 조사관, FIX 제안** | **리눅스 서버 한 대, OS 기본 기능만 사용** |

## 다른 점 네 가지

### 1. LLM은 공격자를 마주하지 않는다
대부분의 LLM 허니팟은 응답 경로에 모델을 둡니다. 그 대가는 세 가지입니다.
- **프롬프트 인젝션이 양방향으로 열린다.** 공격자가 허니팟의 모델에게 직접 말을 걸 수 있습니다.
- **일관성이 깨진다.** 모델이 앞의 답과 모순되는 파일이나 자격증명을 지어냅니다.
- **명령마다 API 비용과 지연이 붙는다.** 공격자가 많이 움직일수록 방어자 비용이 커집니다.

직접 측정한 결과도 같습니다([honeypot-bench.md](../honeypot-bench.md)). SSH 응답 경로에 LLM을 두었을 때는 모델이 실제 미끼와 다른 자격증명을 지어내거나 캐릭터를 벗어나 거부해서, 10회 중 5회만 속았습니다. 에이전트가 실제로 쓰는 문법을 C로 옮기자 10회 중 10회 속았고 의심은 0회였습니다. 지금 SSH 세션은 LLM을 아예 시작하지 않습니다(`src/trap/trap.c`의 `S.no_llm = 1`, `demo/trap_test.sh`가 검사).

### 2. 비용 비대칭: tarpit
AI 공격 에이전트는 돌리기는 싸지만 시간과 토큰을 소모합니다. 세션이 AI 판정(`ai >= 2`)에 도달하면 모든 응답을 늦게 돌려줍니다. 지연 시간은 `profile.conf`의 `tarpit_ms`로 정하고, 그 값의 50~150% 사이에서 흔듭니다. 고정 지연은 그 자체로 허니팟의 지문이 되기 때문입니다. 우리 쪽 비용은 잠든 프로세스 하나입니다. 절대 시각 `CLOCK_MONOTONIC` 마감으로 `clock_nanosleep`을 호출하므로 시그널이 와도 지연이 늘어나지 않습니다. 사람은 판정 전까지 느려지지 않습니다. 대시보드와 `trap_sessions`에 에이전트를 붙잡아 둔 시간이 표시됩니다.

### 3. 서버 한 대 안의 닫힌 고리: 기만 → 귀속 → 대응
- 세션마다 고유 canary가 붙습니다. 미끼 파일에 그 값이 들어가므로, 나중에 다른 곳에서 그 자격증명이 나타나면 정확히 어느 세션에서 유출됐는지 알 수 있습니다.
- 미끼 계정명이 실제 `sshd` 로그인 시도(`auth.log`)에 나타나면 데몬이 경보를 냅니다.
- 운영자가 자연어로 물으면, LLM은 허용목록에 있는 읽기 전용 도구만 실행하고 RISK, FINDINGS, FIX 제안으로 답합니다. 적용은 사람이 합니다.

Palisade 허니팟은 AI 공격자를 측정하지만 탐지에서 멈춥니다. KISA 편람의 제품들은 기만(테라그리드, Cyberflare)과 AI 분석(이글루 AiR)이 서로 다른 제품으로 나뉘어 있습니다.

### 4. 가짜 프로토콜 스택 없이 OS 기본 기능으로 만든다
프로토콜은 진짜 OpenSSH가 처리하고, `ForceCommand`가 미끼 셸을 실행합니다. 그래서 지문을 잡힐 Cowrie, AsyncSSH, Go SSH 서버가 없고, 추가로 열리는 네트워크 서비스도 없습니다. 나머지도 운영체제 기능을 직접 씁니다. 메시지 큐, POSIX 공유 메모리와 세마포어, `fcntl` 레코드 락, `setrlimit`, 시그널, `fork`/`exec`와 파이프입니다([시스템 콜 맵](../spec/10-syscall-map.md)).

## 한계 (솔직하게)
- **기만을 아는 에이전트.** [Rouxii](https://arxiv.org/abs/2609.26555)는 허니팟 지문을 학습한 에이전트가 미끼를 피한다고 보고합니다. 우리 것을 포함해 모든 기만은 군비 경쟁입니다.
- **짧은 세션.** 명령이 두 개뿐인 세션은 간격 표본이 부족해 AI 기준선 아래에 남는 경우가 많습니다(벤치 3라운드 참고).
- **사람 오판.** AI로 잘못 판정된 사람은 느려집니다. 그래서 독립 신호 3개 중 2개가 필요합니다.

## 확장 방향 (설계만, 미구현)
| 아이디어 | 방법 | 지금 하지 않는 이유 |
|---|---|---|
| 세션별 커널 격리 | 경로 샌드박스 위에 `unshare(CLONE_NEWUSER\|CLONE_NEWNS\|CLONE_NEWPID)` + seccomp | 특권 헬퍼와 별도 검토가 필요 |
| 운영 서버의 허니파일 | 미끼 영역 밖 canary 파일에 `inotify`(`IN_OPEN`/`IN_ACCESS`) 또는 `fanotify` | 별도 배포 시나리오 |
| 미끼 파일 안의 판별 문구 | 짧은 세션에서 판별 문구 반응 신호를 잡을 두 번째 기회 | 속는 비율에 영향이 없는지 먼저 측정해야 함 |
| 단계적 tarpit / context bomb | 신호가 쌓일수록 지연을 늘리거나 그럴듯한 대용량 출력 ([aitarpit](https://github.com/rbidou/aitarpit)) | 미끼가 드러나지 않는지 벤치로 확인해야 함 |
| 여러 서버 canary 공유 | Unix 소켓/TCP 수집기로 canary 레지스트리 공유 | 이번 릴리스는 서버 한 대 범위 |
