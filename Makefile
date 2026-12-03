# haetae — Ubuntu 24.04
# 의존성: sudo apt install build-essential libcurl4-openssl-dev libjson-c-dev libssl-dev
CC      ?= gcc
CFLAGS  ?= -Wall -Wextra -O2
# 결과 1줄(512B) 등 고정 버퍼 잘림은 의도된 동작이라 format-truncation 경고는 끈다
CFLAGS  += -std=gnu11 -D_GNU_SOURCE -Wno-format-truncation -pthread -Iinclude
SRC     := $(wildcard src/*.c src/tools/*.c)

TRAP_SRC := $(wildcard src/trap/*.c) src/llm.c src/util.c

all: haetae llm_helper haetae-trap haetaed lab/ai-attacker

haetae: $(SRC) include/haetae.h include/exception.h include/trap.h
	$(CC) $(CFLAGS) -o $@ $(SRC) -ljson-c -lrt -lcrypto -lm

llm_helper: helper/llm_helper.c
	$(CC) $(CFLAGS) -o $@ $< -lcurl -ljson-c

haetae-trap: $(TRAP_SRC) src/trap/trapsh.h include/trap.h include/haetae.h
	$(CC) $(CFLAGS) -o $@ $(TRAP_SRC) -ljson-c -lrt

haetaed: src/daemon/haetaed.c include/trap.h
	$(CC) $(CFLAGS) -o $@ $< -ljson-c -lrt

# 시연 전용 AI 공격 에이전트 (127.0.0.1 또는 HAETAE_LAB_HOST만 공격)
lab/ai-attacker: lab/ai-attacker.c src/llm.c src/util.c include/haetae.h
	$(CC) $(CFLAGS) -DHAETAE_LLM_RAW -o $@ lab/ai-attacker.c src/llm.c src/util.c -ljson-c -lrt
	ln -sf ../llm_helper lab/llm_helper    # llm.c는 실행파일 옆의 llm_helper를 띄운다

clean:
	rm -f haetae llm_helper haetae-trap haetaed lab/ai-attacker lab/llm_helper
	rm -rf trapdata

demo-env: all
	sh demo/setup.sh

demo-clean:
	sh demo/clean.sh

test: all trap-local
	sh demo/test.sh

scenarios: all
	bash demo/scenarios.sh

demo-exception: all
	sh demo/exception.sh live

# 허니팟: 로컬 테스트용 데이터 폴더 (미끼 계정 없이 ./haetae-trap --local)
trap-local: haetae-trap
	mkdir -p trapdata/sessions trapdata/spool trapdata/log
	rm -rf trapdata/template && cp -r decoy/template decoy/profile.conf trapdata/
	@echo "HAETAE_TRAP_DIR=trapdata ./haetae-trap --local"

trap-test: all trap-local
	sh demo/trap_test.sh

# 실제 배포 (root, Ubuntu 24.04): 미끼 계정 backup + sshd Match + /var/lib/haetae
trap-install: all
	sh lab/install.sh

# 시연 환경: 설치 + 빵부스러기(web 계정) + 데몬 시작
trap-demo: all
	sh lab/install.sh --demo

# 되돌리기 (수집 데이터는 보존, 지우려면: sudo sh lab/uninstall.sh --purge)
trap-uninstall:
	sh lab/uninstall.sh

.PHONY: all clean demo-env demo-clean test scenarios demo-exception trap-local trap-test trap-install trap-demo trap-uninstall
