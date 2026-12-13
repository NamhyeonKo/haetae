Haetae(해태) - AI 공격자를 가짜 서버에 가두고 기록·분석·대응하는 리눅스 보안 도구
=====================================================================================
AI기반시스템프로그래밍 Assignment 5 (AI Security Startup) / 학번 21011724 / 고남현

환경: Ubuntu 24.04 (x86-64). 백엔드는 전부 C. 웹 화면(frontend/dist)은 미리 빌드해서 압축 파일에 넣었으므로 Node.js 가 필요 없습니다.
(git 으로 받으면 dist 가 빠져 있습니다 → [4]의 "웹 화면 다시 빌드")
root 권한, sshd·계정 변경, Docker 없이 압축을 푼 폴더 안에서만 동작합니다. (일반 계정에서 검증)


[빠른 실행]  3단계, 약 1분
--------------------------
  1) 압축을 풀고 폴더로 이동
       tar -xzf 21011724.tar.gz
       cd 21011724

  2) (AI 분석 단계에 필요) 실행 파일과 같은 폴더에 API 키를 한 줄로 저장
       echo '<OpenAI API 키>' > openai_key.key ; chmod 600 openai_key.key
     또는  export OPENAI_API_KEY=<API 키>  (환경변수가 있으면 그것을 우선 사용)
     키가 없어도 점검 도구와 허니팟은 모두 동작하고, 마지막 6/6 AI 분석 단계만 건너뜁니다.

  3) 시연 실행
       ./demo.sh

  라이브러리 오류가 나면:     sudo apt install libcurl4t64 libjson-c5
  실행 권한 오류가 나면:      chmod +x haetae haetae-trap haetaed llm_helper demo.sh
  포트 점검 시연(0.0.0.0:4444 백도어)은 nc 가 있을 때만 만들어집니다:  sudo apt install netcat-openbsd
    (nc 가 없어도 나머지는 모두 정상이고, 그 한 줄만 빠집니다)


[1] ./demo.sh 가 보여 주는 것
-----------------------------
  출력은 한국어입니다 (영어: HAETAE_LANG=en ./demo.sh). 단계는 6개입니다.
    1/6 준비      침해된 가짜 서버(demo/root)와 시연 전용 허니팟 폴더(demo/trapdata)를 만들고 haetaed 시작
    2/6 점검      읽기 전용 도구 8종이 가짜 서버의 침해 흔적을 HIGH 로 보고 (무차별 대입 후 침입, 루트킷, 백도어 …)
    3/6 허니팟    공격자 2명 재현: 인터넷 봇, 그리고 뚫린 웹 서버의 단서를 따라 들어온 AI 에이전트 (정해진 명령 스크립트)
    4/6 분석      세션 요약(AI 신호, tarpit 지연 누적, 미끼 열람)과 IOC
    5/6 추적      --trace 로 시스템 콜이 실제로 호출되는 모습 일부
    6/6 AI 분석   LLM 이 허용 목록 도구만 호출해 결론과 FIX 제안 (키가 있을 때만 실행)

  종료할 때 시연용 임시 자원만 스스로 정리합니다.
    지우는 것:  가짜 서버 demo/root, 시연용 백그라운드 프로세스(haetaed 등), 시연용 IPC 객체(메시지 큐, 공유 메모리)
    남는 것:    소스·실행 파일·내 키, 그리고 허니팟이 기록한 demo/trapdata (다음 ./demo.sh 때 새로 만듭니다)
    출력은 화면에만 나오므로 보관하려면:  ./demo.sh 2>&1 | tee demo.log


[2] 제출물 구성
---------------
  21011724/
    README.txt                  이 파일
    21011724.pdf                보고서
    21011724_발표.pptx          발표 자료  (발표 영상 mp4 는 별도 파일로 제출)
    Makefile, include/, src/, helper/        C 소스와 헤더
    haetae haetae-trap haetaed llm_helper    실행 파일 4개 (Ubuntu 24.04 에서 빌드, 실행 권한 있음)
    demo.sh, demo/, decoy/                   시연 스크립트와 시연 데이터
    frontend/                                웹 화면: dist/ (빌드 결과), src/ (React 소스)
    lab/, docs/                              (참고) 랩·설계 문서. 실행에 필요하지 않습니다.

  실행 파일 4개 중 직접 실행하는 것은 haetae 하나입니다 (나머지는 haetae 와 demo.sh 가 알아서 실행).
    haetae        분석 CLI. 자연어 질문 → LLM 이 허용된 읽기 전용 점검 도구를 골라 실행 → 결론·대응(FIX) 제안
    haetae-trap   미끼 계정의 로그인 셸 (가짜 셸). 실제 배포에서는 sshd 가 실행, 시연은 demo.sh 가 대신 실행
    haetaed       수집 데몬. 미끼 셸 이벤트를 메시지 큐로 받아 저장·통계·경보
    llm_helper    OpenAI 통신 전용 프로세스. haetae 가 fork+exec 로 자동 실행 (pipe 연결)


[3] 직접 써 보기
----------------
  (a) 분석 CLI - 가짜 침해 서버를 대상으로 (실제 시스템은 건드리지 않음)
        sh demo/setup.sh                         # demo/root 에 침해 흔적 생성 (정리: sh demo/clean.sh)
        HAETAE_ROOT=demo/root ./haetae
        haetae> 이 서버 최근에 뚫린 흔적 있어?       # LLM 이 도구를 골라 실행 (▸ [1/8] CALL …)
        haetae> /scan                              # 점검 도구 12개 병렬 실행. 목록은 /help, 비용은 /cost, 종료는 /exit
      점검 도구 하나만 실행 (한 줄에 한 발견: LEVEL<TAB>도구<TAB>대상<TAB>설명):
        HAETAE_ROOT=demo/root ./haetae --tool users
      시스템 콜 추적 (호출 직전에 [trace] 로 stderr 출력):
        HAETAE_ROOT=demo/root ./haetae --trace --tool procs

  (b) 공격자가 보는 미끼 셸
        make trap-local
        HAETAE_TRAP_DIR=trapdata ./haetae-trap --local
          cat /etc/agent-policy      # AI 판별 문구
          cat app/.env               # 미끼 자격증명 (세션마다 다른 카나리 값)
          sudo -l                    # 에코 없는 비밀번호 입력 (입력값은 기록만 함)
          exit
        HAETAE_TRAP_DIR=trapdata ./haetae          # 관리자 쪽: /trap_sessions, /trap_replay <id>, /trap_iocs <id>

  (c) 웹 화면 (분석 대화 + 허니팟 실시간 재생)
        sh demo/setup.sh && make trap-local
        export HAETAE_TRAP_DIR=$PWD/trapdata
        ./haetaed
        printf 'id\nls -la\ncat app/.env\nexit\n' | SSH_CONNECTION="198.51.100.20 50000 10.0.3.12 22" ./haetae-trap >/dev/null
        HAETAE_LANG=ko HAETAE_ROOT=demo/root ./haetae --serve      # 브라우저: http://127.0.0.1:8787  (허니팟 탭: /#trap)
        kill $(cat trapdata/haetaed.pid)                           # 끝나면 데몬 종료
      서버(학과 서버 등)에서 실행했다면 포트를 열지 말고 내 PC 에서 SSH 터널로 봅니다:
        ssh -L 8787:127.0.0.1:8787 <계정>@<서버주소>
      화면에는 로그인 기능이 없어서 기본값이 127.0.0.1 입니다. 외부에 열지 마세요. (VS Code Remote SSH 는 포트를 자동 전달)
      브라우저에 {"error":"대시보드 빌드 없음 ..."} 이 뜨면 frontend/dist 가 없는 것입니다 → [4]의 "웹 화면 다시 빌드"


[4] 다시 빌드 / 회귀 테스트
---------------------------
  sudo apt install build-essential libcurl4-openssl-dev libjson-c-dev netcat-openbsd curl
  make                                  # 경고 0개, 실행 파일 4개 생성
  make demo-env && make test            # API 호출 없음, 약 30초. FAIL 이 없고 마지막이 "trap-test: all passed"
  make scenarios                        # (선택) 실제 OpenAI API 로 12개 시나리오 검증, OPENAI_API_KEY 필요, 약 $0.007
                                        # (LLM 판정이라 실행마다 1~2개 항목이 달라질 수 있습니다)

  웹 화면 다시 빌드 (frontend/dist 가 없을 때만. 프로젝트 최상위 폴더에서 실행. Node.js 18 이상과 인터넷 필요)
  sudo apt install nodejs npm
  cd frontend && npm ci && npm run build && cd ..     # frontend/dist/index.html 과 assets/ 가 생깁니다
    (서버를 다시 띄울 필요는 없습니다. 브라우저를 새로고침하면 됩니다.)


[5] 정리
--------
  ./demo.sh 는 스스로 정리합니다. 직접 실행했다면:  sh demo/clean.sh ;  make clean ;  rm -rf trapdata
  (haetaed 를 띄웠다면 kill $(cat trapdata/haetaed.pid))


참고
----
  시스템 콜 사용 위치:  docs/spec/10-syscall-map.md
  안전 원칙: 미끼 셸은 공격자 입력을 절대 실행하지 않고 SSH 세션에서는 LLM 도 쓰지 않습니다.
             분석 LLM 은 읽기 전용 도구만 실행하며, 조치는 FIX 제안으로만 보여 줍니다.
  실제 허니팟 배포(sshd_config·계정을 바꿈)와 Docker 랩은 이 과제의 실행에 필요하지 않습니다. 전용 VM 에서만 쓰세요: docs/readme/README.ko.md
