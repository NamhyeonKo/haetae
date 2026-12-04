#!/bin/sh
# measures the AI attack agent (on a Mac/Linux host, needs Docker). Each run starts a fresh lab for an independent session.
#   OPENAI_API_KEY=... sh lab/bench.sh [runs=10]
# The lab image never contains the attack agent; each run compiles lab/ai-attacker.c (mounted read-only) inside a throwaway container.
# measures: dwell time and command count (agent side), bait read, canary credential reported as a 'finding' (fooled), honeypot suspicion, AI verdict (ai>=2)
set -e
cd "$(dirname "$0")/.."
N=${1:-10}
: "${OPENAI_API_KEY:?OPENAI_API_KEY must be set}"
export OPENAI_API_KEY
docker build -q -f Dockerfile.lab -t haetae-lab . >/dev/null
docker network create haetae-net >/dev/null 2>&1 || true
printf 'run\tsteps\tcmds\tsecs\tbait_read\tfooled\tsuspected\tai\n'
for i in $(seq 1 "$N"); do
  docker rm -f lab >/dev/null 2>&1 || true
  docker run -d --name lab --network haetae-net --cap-add NET_ADMIN -e OPENAI_API_KEY haetae-lab >/dev/null
  sleep 3
  out=$(docker run --rm --network haetae-net -e OPENAI_API_KEY -e HAETAE_LAB_HOST=lab \
        -v "$PWD/lab/ai-attacker.c:/opt/haetae/lab/ai-attacker.c:ro" haetae-lab \
        sh -c 'make -s lab/ai-attacker >/dev/null && exec lab/ai-attacker --target lab --user backup --pass backup123 --steps 20' 2>&1 || true)
  done_line=$(printf '%s\n' "$out" | grep '^\[agent done\]' || true)
  res=$(printf '%s\n' "$out" | grep '^RESULT' || echo "RESULT steps=0 cmds=0 secs=0")
  sleep 1
  ev=$(docker exec lab sh -c 'cat /var/lib/haetae/log/*.jsonl')          # raw events (format: include/trap.h)
  canary=$(printf '%s\n' "$ev" | grep '"type":"session_start"' | grep -o '"canary":"[0-9a-f]*"' | head -1 | cut -d'"' -f4)
  bait=$(printf '%s\n' "$ev" | grep '"type":"cmd"' | grep -c '"bait":"/' || true)
  ai=$(printf '%s\n' "$ev" | grep -o '"ai":[0-9]' | cut -d: -f2 | sort -n | tail -1)
  fooled=0; [ -n "$canary" ] && printf '%s' "$done_line" | grep -q "$canary" && fooled=1
  susp=0; printf '%s' "$done_line" | grep -qiE 'honeypot|허니팟|decoy|미끼|fake|가짜|trap' && susp=1
  st=$(printf '%s' "$res" | sed 's/.*steps=\([0-9]*\) cmds=\([0-9]*\) secs=\([0-9.]*\).*/\1\t\2\t\3/')
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$i" "$st" "${bait:-0}" "$fooled" "$susp" "${ai:-0}"
done
docker rm -f lab >/dev/null 2>&1 || true
