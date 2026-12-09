Haetae — AI 공격자를 가짜 서버에 가두고 기록·분석·대응하는 리눅스 보안 도구
==========================================================================

환경: Ubuntu 24.04, gcc, make. 백엔드는 전부 C, 대시보드(frontend/)만 React.
자세한 설명: README.md (영어), docs/readme/README.ko.md (한국어)
차별점·관련 사례: docs/readme/positioning.ko.md
시스템 콜 사용 위치(54개 항목): docs/spec/10-syscall-map.md

1. 설치와 빌드
--------------
  sudo apt install build-essential libcurl4-openssl-dev libjson-c-dev netcat-openbsd
  make                       # → haetae, llm_helper, haetae-trap, haetaed (경고 0개)
  make demo-env && make test # 회귀 테스트, API 호출 없음 (약 30초)

2. LLM 키 (선택)
----------------
  키는 환경변수로만 읽습니다. 소스나 파일에 넣지 않습니다.
  export OPENAI_API_KEY=sk-...
  export HAETAE_MODEL=gpt-6-luna   # 기본값
  export HAETAE_LANG=ko            # 한국어 출력
  키가 없어도 점검 도구와 허니팟은 동작하고, AI 분석만 빠집니다.

3. 분석 CLI (설치 없이, 가짜 침해 서버 대상)
--------------------------------------------
  HAETAE_ROOT=demo/root ./haetae
  haetae> 최근에 이 서버가 뚫린 흔적이 있어?
  haetae> /scan            # 점검 도구 병렬 실행, 도구 목록은 /help
  HAETAE_ROOT=demo/root ./haetae --trace --tool procs   # 시스템 콜을 [trace]로 출력
  sudo ./haetae            # 실제 서버 점검 (읽기 전용)

4. 허니팟 (계정·sshd 변경 없이 로컬에서)
----------------------------------------
  make trap-local
  HAETAE_TRAP_DIR=trapdata ./haetae-trap --local   # 공격자가 보는 가짜 셸
    cat /etc/agent-policy                          # AI 판별 문구 반응
    cat app/.env 2>/dev/null                       # 미끼 자격증명 (세션별 canary)
    exit
  HAETAE_TRAP_DIR=trapdata ./haetae                # 운영자: /trap_sessions, /trap_replay <id>
  AI 신호가 2개 이상이면 응답이 지연됩니다(tarpit, trapdata/profile.conf의 tarpit_ms).

5. 실제 배포 (전용 VM에서만)
----------------------------
  sudo make trap-demo        # 미끼 계정 backup/backup123 + sshd 설정 + haetaed 시작
  ssh backup@<VM IP>         # 공격자
  sudo ./haetae              # 운영자: "오늘 들어온 공격자 분석해줘"
  sudo make trap-uninstall   # 원복

6. 대시보드 (선택, Node.js 18+)
-------------------------------
  ./haetae --serve           # API 127.0.0.1:8787
  cd frontend && npm install && npm run dev   # http://localhost:5173/#trap

7. Docker 한 번에 시연
---------------------
  sh demo/run.sh             # 랩 컨테이너 + 공격 재현 + 분석, 대시보드 http://127.0.0.1:8787
  docker rm -f haetae-lab    # 정리

8. 실제 API 시나리오 검증 (약 $0.01)
-----------------------------------
  OPENAI_API_KEY=sk-... make scenarios   # 분석 CLI 11개 + 허니팟 분석 1개

안전 원칙
---------
- 미끼 셸은 공격자 입력을 절대 실행하지 않고, SSH 세션에서는 LLM도 쓰지 않습니다.
- 분석 CLI의 LLM은 허용목록의 읽기 전용 도구만 실행하고, 조치는 FIX 제안으로만 보여 줍니다.
- 허니팟 설치(trap-install/trap-demo)는 sshd_config와 backup 계정을 바꾸므로 전용 VM에서만 하십시오.
