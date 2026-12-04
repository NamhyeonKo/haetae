# haetae — Ubuntu 24.04
# dependencies: sudo apt install build-essential libcurl4-openssl-dev libjson-c-dev
CC      ?= gcc
CFLAGS  ?= -Wall -Wextra -O2
# truncation into fixed buffers (e.g. a 512-byte result line) is intended, so format-truncation warnings are off
CFLAGS  += -std=gnu11 -D_GNU_SOURCE -Wno-format-truncation -pthread -Iinclude
SRC     := $(wildcard src/*.c src/tools/*.c)

TRAP_SRC := $(wildcard src/trap/*.c) src/llm.c src/util.c

all: haetae llm_helper haetae-trap haetaed

haetae: $(SRC) include/haetae.h include/trap.h
	$(CC) $(CFLAGS) -o $@ $(SRC) -ljson-c -lrt -lm

llm_helper: helper/llm_helper.c
	$(CC) $(CFLAGS) -o $@ $< -lcurl -ljson-c

haetae-trap: $(TRAP_SRC) src/trap/trapsh.h include/trap.h include/haetae.h
	$(CC) $(CFLAGS) -o $@ $(TRAP_SRC) -ljson-c -lrt

haetaed: src/daemon/haetaed.c include/trap.h
	$(CC) $(CFLAGS) -o $@ $< -ljson-c -lrt

# demo-only AI attack agent (attacks only 127.0.0.1 or HAETAE_LAB_HOST)
lab/ai-attacker: lab/ai-attacker.c src/llm.c src/util.c include/haetae.h
	$(CC) $(CFLAGS) -DHAETAE_LLM_RAW -o $@ lab/ai-attacker.c src/llm.c src/util.c -ljson-c -lrt
	ln -sf ../llm_helper lab/llm_helper    # llm.c starts the llm_helper next to the executable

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

# honeypot: data folder for local tests (./haetae-trap --local, no decoy account)
trap-local: haetae-trap
	mkdir -p trapdata/sessions trapdata/spool trapdata/log
	rm -rf trapdata/template && cp -r decoy/template decoy/profile.conf trapdata/
	@echo "HAETAE_TRAP_DIR=trapdata ./haetae-trap --local"

trap-test: all trap-local
	sh demo/trap_test.sh

# real deployment (root, Ubuntu 24.04): decoy account backup + sshd Match + /var/lib/haetae
trap-install: all
	sh lab/install.sh

# demo environment: install + breadcrumbs (web account) + start the daemon
trap-demo: all
	sh lab/install.sh --demo

# revert (collected data is kept; to delete: sudo sh lab/uninstall.sh --purge)
trap-uninstall:
	sh lab/uninstall.sh

.PHONY: all clean demo-env demo-clean test scenarios trap-local trap-test trap-install trap-demo trap-uninstall
