# 해태 (Haetae)

[English](README.md) | **한국어**

**AI로 해킹하는 시대에, AI 공격자를 가짜 서버에 가두고 기록·분석·대응하는 리눅스 보안 도구.**
C로 작성했고 Ubuntu 24.04에서 빌드·테스트합니다.

| 구성 | 실행파일 | 하는 일 |
| --- | --- | --- |
| 분석 CLI | `haetae` | 서버 침해 흔적 점검. 자연어로 물으면 LLM이 **읽기 전용** 점검 도구를 골라 실행하고 결론과 대응(FIX)을 제안 |
| 미끼 쉘 | `haetae-trap` | 미끼 계정의 로그인 쉘. 진짜처럼 보이는 가짜 쉘로 공격자(사람·AI 에이전트)를 붙잡고 모든 명령을 기록 |
| 수집 데몬 | `haetaed` | 미끼 쉘의 이벤트를 받아 저장·통계·경보 (탈취한 미끼 자격증명 사용 감지) |
| 대시보드 | `frontend/` | 허니팟 세션 실시간 재생, AI 분석 버튼 (React) |

```text
공격자 ──ssh──▶ sshd ──▶ haetae-trap ──msg queue──▶ haetaed ──▶ <data>/log/*.jsonl
                         (가짜 쉘·미끼·LLM)            (저장·통계·경보)        │
                                                                              ▼
                              관리자 ◀── haetae (분석 CLI · FIX) ◀── 대시보드
```

실측: AI 공격 에이전트 10회 중 **10회**가 미끼 자격증명을 진짜로 믿고 보고했고, 허니팟이라고 의심한 경우는 0회였습니다 ([docs/honeypot-bench.md](docs/honeypot-bench.md)).

> ⚠️ **허니팟은 전용 VM이나 컨테이너에서만 설치하세요.** `make trap-install`은 `sshd_config`, 계정 `backup`, `/etc/shells`를 바꿉니다.
> `make trap-uninstall`로 되돌릴 수 있습니다. 분석 CLI(`haetae`)는 읽기 전용이라 일반 서버에서 써도 됩니다.

---

## 목차

1. [Linux에서 바로 실행 (기본)](#1-linux에서-바로-실행-기본)
2. [Windows에서 Docker로 실행](#2-windows에서-docker로-실행)
3. [macOS에서 Docker로 실행](#3-macos에서-docker로-실행)
4. [사용법](#4-사용법)
5. [구조](#5-구조)
6. [안전 원칙](#6-안전-원칙)
7. [개발에 참여하기](#7-개발에-참여하기)

---

## 1. Linux에서 바로 실행 (기본)

Ubuntu 22.04/24.04 또는 Debian 계열 기준입니다.

### 1-1. 설치와 빌드

```sh
sudo apt install build-essential libcurl4-openssl-dev libjson-c-dev libssl-dev netcat-openbsd
git clone https://github.com/NamhyeonKo/haetae.git haetae && cd haetae
make                       # → haetae, llm_helper, haetae-trap, haetaed, lab/ai-attacker
make demo-env && make test # 회귀 테스트 (API 호출 없음, 약 30초)
```

### 1-2. LLM 키 (선택)

키가 없으면 AI 없이 점검 결과만 보여 주고, 미끼 쉘은 C로 흉내 낼 수 있는 명령만 답합니다.

```sh
export OPENAI_API_KEY=sk-...      # 또는 실행파일 옆 openai_key.key 에 한 줄 (chmod 600, 커밋 금지)
export HAETAE_MODEL=gpt-6-luna    # 선택
```

### 1-3. 분석 CLI 써 보기 (설치 없이)

```sh
HAETAE_ROOT=demo/root ./haetae    # 시연 모드: demo/root에 심어 둔 침해 흔적을 점검
haetae> 이 서버 최근에 뚫린 흔적 있어?
haetae> /scan                     # 점검 도구 12개 병렬 (도구 목록: /help)
sudo ./haetae                     # 실제 서버 점검
```

### 1-4. 허니팟 써 보기 (계정·sshd 변경 없이)

```sh
make trap-local
HAETAE_TRAP_DIR=trapdata ./haetae-trap --local         # 공격자 입장에서 가짜 쉘 체험
backup@prod-db-02:~$ cat app/.env                      # 미끼 자격증명 (세션마다 다른 카나리 포함)
backup@prod-db-02:~$ sudo -l                           # 에코 없는 비밀번호 수집
backup@prod-db-02:~$ exit
HAETAE_TRAP_DIR=trapdata ./haetae                      # 관리자 입장: /trap_sessions, /trap_replay <id>
```

데몬 없이 실행하면 이벤트는 `trapdata/spool/`에 쌓입니다.

### 1-5. 허니팟 배포 (전용 VM)

```sh
sudo make trap-demo        # 미끼 계정 backup/backup123 + sshd 설정 + 빵부스러기 계정 web + haetaed 시작
                           #   (빵부스러기 없이: sudo make trap-install && sudo ./haetaed)
# 다른 터미널(공격자): ssh backup@<VM IP>     비밀번호 backup123
sudo ./haetae              # 관리자: "오늘 들어온 공격자 분석해줘" → ATT&CK 단계, AI 판정, IOC, FIX
journalctl -t haetaed      # 경보 (rsyslog가 있으면 /var/log/syslog)
```

설치가 하는 일은 [lab/install.sh](lab/install.sh)에 모두 있습니다.

- `/usr/local/bin`에 `haetae-trap`·`llm_helper`를 둡니다.
- `backup` 계정의 쉘을 trap으로, 홈을 `/home/backup`으로 바꿉니다. Ubuntu에 원래 있는 시스템 계정입니다.
- `sshd_config`에 `Match User backup` 블록을 넣습니다: ForceCommand, 포워딩·터널 금지, 판별 문구 배너.
- 데이터 폴더 `/var/lib/haetae`를 만듭니다.

### 1-6. 대시보드 (선택, Node.js 18+)

```sh
./haetae --serve                                  # API 127.0.0.1:8787 (허니팟 데이터는 sudo 필요)
cd frontend && npm install && npm run dev         # http://localhost:5173/#trap
```

### 1-7. 되돌리기

```sh
sudo make trap-uninstall          # sshd 설정·backup 계정·web 계정·실행파일 원복, 수집 데이터는 보존
sudo sh lab/uninstall.sh --purge  # /var/lib/haetae까지 삭제
```

---

## 2. Windows에서 Docker로 실행

[Docker Desktop](https://www.docker.com/products/docker-desktop/)(WSL 2 백엔드)이 필요합니다.
Windows에서 바로 빌드하지 않고, 랩 컨테이너 하나에 sshd·미끼 계정·데몬·분석 API를 모두 띄웁니다.
아래는 PowerShell 기준입니다.

### 2-1. 랩 띄우기

```powershell
git clone https://github.com/NamhyeonKo/haetae.git haetae; cd haetae
docker network create haetae-net
docker build -f Dockerfile.lab -t haetae-lab .
$env:OPENAI_API_KEY = "sk-..."                    # 선택
docker run -d --name lab --network haetae-net --cap-add NET_ADMIN `
  -p 2222:22 -p 127.0.0.1:8787:8787 -e OPENAI_API_KEY haetae-lab
```

`--cap-add NET_ADMIN`은 FIX `block-ip`(iptables)를 컨테이너 안에서 실행하기 위해 필요합니다.

### 2-2. 공격하고 분석하기

```powershell
ssh -p 2222 backup@127.0.0.1                      # 공격자 (비밀번호 backup123, Windows 10+ 기본 ssh)
docker exec -it lab ./haetae                      # 관리자 분석 CLI
docker exec -it lab sh -c "tail -f /var/log/syslog | grep haetaed"   # 실시간 경보
```

### 2-3. 대시보드 (Windows에 Node.js 18+)

```powershell
cd frontend; npm install; npm run dev             # http://localhost:5173/#trap
```

### 2-4. AI 공격 에이전트 시연·실측 (API 키 필요)

```powershell
docker run --rm -it --network haetae-net -e OPENAI_API_KEY -e HAETAE_LAB_HOST=lab haetae-lab `
  lab/ai-attacker --target lab --user backup --pass backup123
```

`ai-attacker`는 `127.0.0.1`과 `HAETAE_LAB_HOST`로 지정한 랩 호스트만 공격하고, 그 밖의 대상은 실행을 거부합니다.
10회 실측(`sh lab/bench.sh 10`)은 bash가 필요하므로 WSL에서 실행하세요.

### 2-5. 정리

```powershell
docker rm -f lab; docker network rm haetae-net
```

> 랩 이미지를 다시 빌드하면 컨테이너의 SSH 호스트 키가 바뀝니다. `ssh`가 경고하면 `ssh-keygen -R "[127.0.0.1]:2222"`로 지우고 다시 접속하세요.
>
> 줄바꿈: 저장소의 `.gitattributes`가 모든 파일을 LF로 유지합니다. 직접 복사한 `.sh` 파일이 CRLF면 컨테이너에서 실행되지 않습니다.

---

## 3. macOS에서 Docker로 실행

해태는 System V msg queue, `/proc`, sshd 설정을 쓰는 **Linux 전용** 프로그램이라 macOS에서는 직접 빌드할 수 없습니다.
[Docker Desktop for Mac](https://www.docker.com/products/docker-desktop/)으로 Ubuntu 24.04 컨테이너에서 실행합니다.
Apple Silicon과 Intel 모두 같은 명령으로 됩니다(이미지는 각 아키텍처로 빌드됩니다).

### 3-1. 회귀 테스트

```sh
docker build -t haetae-dev .                      # 개발용 이미지 (빌드 도구만)
docker run --rm -v "$PWD":/src haetae-dev bash -c \
  'cp -r /src /w && cd /w && make && make demo-env && make test'
```

소스를 컨테이너 안(`/w`)으로 복사해 빌드하므로 Mac 작업 폴더에는 실행파일이 생기지 않습니다.
마운트된 폴더(`/src`)에서 바로 빌드하지 마세요. Docker Desktop의 bind mount는 프로세스 간 `fcntl` 락을 지키지 않아, 데몬의 중복 실행 거부 테스트가 실패합니다.

### 3-2. 분석 CLI 써 보기

```sh
docker run --rm -it -p 127.0.0.1:8787:8787 -v "$PWD":/src haetae-dev bash
# 컨테이너 안
cp -r /src /w && cd /w && make && make demo-env
HAETAE_ROOT=demo/root ./haetae                    # 대시보드 API가 필요하면: HAETAE_BIND=0.0.0.0 HAETAE_ROOT=demo/root ./haetae --serve
```

### 3-3. 허니팟 랩

Windows 절과 같은 `Dockerfile.lab`을 씁니다.

```sh
docker network create haetae-net
docker build -f Dockerfile.lab -t haetae-lab .
export OPENAI_API_KEY=sk-...                      # 선택
docker run -d --name lab --network haetae-net --cap-add NET_ADMIN \
  -p 2222:22 -p 127.0.0.1:8787:8787 -e OPENAI_API_KEY haetae-lab

ssh -p 2222 backup@127.0.0.1                      # 공격자 (비밀번호 backup123)
docker exec -it lab ./haetae                      # 관리자 분석 CLI
cd frontend && npm install && npm run dev         # 대시보드 http://localhost:5173/#trap (Node.js 18+)
```

### 3-4. AI 공격 에이전트 실측

macOS 터미널에서 바로 실행됩니다. 회마다 랩을 새로 띄워 측정합니다.

```sh
OPENAI_API_KEY=sk-... sh lab/bench.sh 10          # 결과 형식은 docs/honeypot-bench.md
```

### 3-5. 정리

```sh
docker rm -f lab; docker network rm haetae-net
```

---

## 4. 사용법

### 분석 CLI (`haetae`)

| 입력 | 동작 |
| --- | --- |
| 자연어 질문 | LLM이 허용 목록의 점검 도구만 골라 실행하고 `RISK / SUMMARY / FINDINGS / FIX`로 답함 |
| `/<도구> [인자]` | 점검 도구 직접 실행: `authlog logins ssh procs cpu ports conns cron persist users sudoers recent hash perm suid view` |
| `/trap_sessions [시간]` `/trap_replay <id>` `/trap_iocs <id>` `/trap_stats` | 허니팟 분석 |
| `/sessions` `/resume <id>` `/history` `/think on` `/exception …` | 세션·생각 모드·임시 접근 검증 |

- FIX는 허용된 형식만 `[y/N]` 승인 뒤에 실행합니다: `chmod`, `usermod -L`, `kill`, `block-ip <IPv4>`, `kill-session <id>`.
- `--trace`를 붙이면 호출하는 시스템 콜이 `[trace]`로 출력됩니다.

### 미끼 쉘이 흉내 내는 것

- **C로 직접 처리**: `ls cd cat head tail grep(정규식) find(-o -maxdepth -exec) ps id uname w history echo printf env which`, 그리고 셸 문법 `; && || |`, 리다이렉트, `for…done`, `if…fi`, `{ }`, `[ ]`, 변수, glob.
- **위험 명령은 흉내만**: `wget curl`(빈 파일), `sudo su`(비밀번호 수집), `./x`(Segfault), `ssh nc telnet`(timeout), 리버스 쉘, 포크 폭탄.
- **그 밖의 명령**: LLM이 호스트 프로필에 맞춰 출력을 생성합니다(세션별 캐시, 40회 상한, 실패 시 `command not found`).
- **적응형 미끼**: 5개 명령마다 공격 의도를 분류해 의도에 맞는 미끼 파일을 만듭니다(카나리 토큰 포함).
- **AI 판별 신호 3개**: 판별 문구 반응, 일정한 입력 간격, 기계적인 명령 형태.

### 주요 환경 변수

| 변수 | 기본값 | 용도 |
| --- | --- | --- |
| `OPENAI_API_KEY` | – | LLM 키 |
| `HAETAE_MODEL` | `gpt-6-luna` | 모델 |
| `HAETAE_ROOT` | – | 분석 CLI 시연용 가짜 루트 (`demo/root`) |
| `HAETAE_TRAP_DIR` | `/var/lib/haetae` | 허니팟 데이터 폴더 |
| `HAETAE_AUTHLOG` | `/var/log/auth.log` | 데몬의 카나리 감지 대상 |
| `HAETAE_BIND` | `127.0.0.1` | `--serve` 바인드 주소 (컨테이너 밖에서 볼 때 `0.0.0.0`) |

---

## 5. 구조

```text
include/          haetae.h (분석 CLI), trap.h (허니팟 IPC 계약·이벤트 형식), exception.h
src/              분석 CLI: main, repl, harness(에이전트 루프·허용 목록·FIX), llm, runner, http, chat, report …
src/tools/        읽기 전용 점검 도구 (도구 1개 = 파일 1개, trap.c = 허니팟 분석)
src/trap/         미끼 쉘: trap(세션·이벤트) shell(파서·실행기) builtins risky sandbox ai(LLM·미끼)
src/daemon/       haetaed
helper/           llm_helper (OpenAI 통신 전용 프로세스, pipe로 연결)
decoy/            미끼 파일시스템 템플릿과 호스트 프로필
lab/              설치·제거 스크립트, 시연 랩, AI 공격 에이전트, 실측 스크립트
demo/             분석 CLI 시연 환경과 회귀 테스트 (test.sh, trap_test.sh)
frontend/         React 대시보드
docs/spec/        설계 문서와 시스템 콜 매핑표 (10-syscall-map.md)
```

- **IPC**: XSI msg queue(trap → 데몬), POSIX 공유메모리 + 세마포어(통계), fcntl 레코드 락(jsonl·스풀).
- **이벤트 형식**: [include/trap.h](include/trap.h) 머리말의 표 하나가 기준입니다.
- **데몬**: W12 방식으로 데몬화합니다(double fork, pid 파일 락).

---

## 6. 안전 원칙

1. 미끼 쉘은 **공격자 입력을 어떤 경우에도 exec하지 않습니다.** `fork/exec`는 `llm_helper` 실행에만 씁니다.
2. 미끼 쉘은 권한 없는 계정으로 돌고 `setrlimit`으로 CPU·파일 크기·프로세스 수가 제한됩니다. 파일 접근은 세션별 미끼 폴더 안으로 제한됩니다.
3. 네트워크 명령은 URL·호스트만 기록하고 실제로 연결하지 않습니다. sshd 설정으로 포워딩·터널도 막습니다.
4. 분석 CLI의 LLM은 허용 목록의 읽기 전용 도구만 호출할 수 있고, LLM에 보내는 내용에서는 비밀번호·토큰·키 값을 가립니다.
5. 해킹백(공격자 시스템 공격)은 하지 않습니다. `ai-attacker`는 랩 호스트만 대상으로 삼는 시연 도구입니다.

---

## 7. 개발에 참여하기

- 변경 후 확인: `make` 경고 0, `make demo-env && make test`. 테스트는 API를 호출하지 않습니다. 실제 API 시나리오는 `make scenarios`(약 $0.01)로 돌립니다.
- 코딩 규칙: [AGENTS.md](AGENTS.md) — 백엔드는 C만 씁니다. 새 시스템 콜은 `TRACE()`로 감싸고 매핑표를 갱신합니다. 새 도구에는 테스트를 추가합니다.
- 설계 문서: [docs/spec/](docs/spec/README.md), 허니팟은 [docs/spec/honeypot/](docs/spec/honeypot/README.md), 공격 시나리오는 [docs/honeypot-scenarios.md](docs/honeypot-scenarios.md).
- 이벤트 필드를 바꾸면 [include/trap.h](include/trap.h)의 표와, 그 표에 적힌 읽는 곳들을 함께 고칩니다.

## 라이선스

[MIT](LICENSE)
