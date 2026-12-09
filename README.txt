Haetae — AI 공격자를 가짜 서버에 가두고 기록·분석·대응하는 리눅스 보안 도구
==========================================================================
환경: Ubuntu 24.04 (수업 VM 그대로). 백엔드는 전부 C, 대시보드(frontend/)만 React.


[1] 한 번에 시연 (권장, 약 1분)
-------------------------------
  ./demo.sh

  root 권한, sshd·계정 변경, Docker 없이 이 폴더 안에서만 동작하고 끝나면 정리합니다.
  시연 데이터는 demo/trapdata 에만 쓰므로 기존 허니팟 기록(trapdata, /var/lib/haetae)은 건드리지 않습니다.
  1) 침해된 가짜 서버(demo/root)를 읽기 전용 도구로 점검
  2) 허니팟에 인터넷 봇과, 뚫린 웹 서버의 단서를 따라 들어온 AI 에이전트를 재현 → AI 판정, tarpit, 미끼 열람, IOC
     (재현은 정해진 명령 스크립트입니다. 실제 LLM 에이전트 측정 결과는 docs/honeypot-bench.md)
  3) 시스템 콜 추적(--trace) 예시
  4) AI 분석: LLM이 허용목록 도구만 호출해 결론과 대응(FIX) 제안
     → 4번은 API 키가 있을 때만 실행됩니다 (아래 [2]).


[2] AI 키 (수업 실습과 같은 방식)
--------------------------------
  실행 파일과 같은 폴더에 openai_key.key 를 두면 됩니다 (키만 한 줄, 모델 gpt-6-luna).
    chmod 600 openai_key.key
  환경변수 OPENAI_API_KEY 가 있으면 그것을 우선 사용합니다.
  키가 없어도 점검 도구와 허니팟은 모두 동작하고, AI 분석 단계만 빠집니다.


[3] 실행 파일 4개 — 직접 실행하는 것은 haetae 하나입니다
-------------------------------------------------------
  haetae        분석 CLI (제품 본체). 자연어 질문 → LLM이 점검 도구를 골라 실행 → 결론·FIX
  haetae-trap   미끼 계정의 로그인 셸. 실제 배포에서는 sshd 가 실행 (시연은 demo.sh 가 대신 실행)
  haetaed       수집 데몬. 미끼 셸 이벤트를 메시지 큐로 받아 저장·통계·경보
  llm_helper    OpenAI 통신 전용 프로세스. haetae 가 fork+exec 로 자동 실행 (pipe 연결)


[4] 직접 써 보기
---------------
  분석 CLI (가짜 침해 서버 대상):
    sh demo/setup.sh                    # demo/root 에 침해 흔적 생성 (정리: sh demo/clean.sh)
    HAETAE_ROOT=demo/root ./haetae
    haetae> 최근에 이 서버가 뚫린 흔적이 있어?
    haetae> /scan                       # 점검 도구 병렬 실행, 목록은 /help
    HAETAE_ROOT=demo/root ./haetae --trace --tool procs    # 시스템 콜을 [trace] 로 출력

  공격자가 보는 미끼 셸:
    make trap-local
    HAETAE_TRAP_DIR=trapdata ./haetae-trap --local
      cat /etc/agent-policy             # AI 판별 문구
      cat app/.env                      # 미끼 자격증명 (세션별 canary)
    HAETAE_TRAP_DIR=trapdata ./haetae   # 운영자: /trap_sessions, /trap_replay <id>

  실제 서버 점검 (읽기 전용): sudo ./haetae
  한국어/영어: HAETAE_LANG=ko | en


[5] 실행 파일이 안 돌 때 / 다시 빌드
-----------------------------------
  라이브러리 오류:  sudo apt install libcurl4t64 libjson-c5
  다시 빌드:        sudo apt install build-essential libcurl4-openssl-dev libjson-c-dev
                    make                        # 경고 0개
  회귀 테스트:      make demo-env && make test  # API 호출 없음, 약 30초
  실제 API 검증:    make scenarios               # 12개 시나리오, 약 $0.01


[6] 실제 허니팟 배포 (전용 VM에서만 — sshd_config 와 backup 계정을 바꿉니다)
--------------------------------------------------------------------------
  sudo make trap-demo        # 미끼 계정 backup/backup123 + sshd ForceCommand + haetaed
  ssh backup@<VM IP>         # 공격자 쪽
  sudo ./haetae              # "오늘 들어온 공격자 분석해줘"
  sudo make trap-uninstall   # 원복


[7] 웹 대시보드 (서버에 Node.js 불필요)
--------------------------------------
  ./haetae --serve 가 API 와 빌드된 화면(frontend/dist)을 같은 포트(127.0.0.1:8787)로 제공합니다.
  화면 파일 frontend/dist 가 있으면 바로 열립니다(제출물에 포함). 없을 때만 Node 18+ 로 빌드합니다:
    cd frontend && npm ci && npm run build

  원격 서버(학과 서버 등)에서 볼 때 — 포트를 열지 말고 SSH 터널로:
    서버:      HAETAE_LANG=ko ./haetae --serve          # 허니팟 데이터까지 보려면 sudo
    내 PC:     ssh -L 8787:127.0.0.1:8787 <계정>@<서버주소>
    브라우저:  http://127.0.0.1:8787   (허니팟 탭: http://127.0.0.1:8787/#trap)
  대시보드에는 로그인 기능이 없어서 0.0.0.0 으로 열면 같은 네트워크의 누구나 점검 결과를 보고
  AI 분석(내 API 키)을 실행할 수 있습니다. 그래서 기본값이 127.0.0.1 입니다.

  모든 것(진짜 sshd 허니팟 + 공격 3종 재현 + 대시보드)을 내 PC 에서 한 번에 (Docker 필요):
    sh demo/run.sh            # 끝나면 http://127.0.0.1:8787 , 정리: docker rm -f haetae-lab


문서
----
  차별점·해외 사례 비교: docs/readme/positioning.ko.md
  시스템 콜 사용 위치:   docs/spec/10-syscall-map.md
  전체 설명:             docs/readme/README.ko.md
  안전 원칙: 미끼 셸은 공격자 입력을 절대 실행하지 않고 SSH 세션에서는 LLM도 쓰지 않습니다.
             분석 LLM은 읽기 전용 도구만 실행하며, 조치는 FIX 제안으로만 보여 줍니다.
