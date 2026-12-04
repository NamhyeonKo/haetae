#!/bin/sh
# one-command demo (on the host, needs only Docker): sh demo/run.sh
#   build and run the lab → replay 3 attackers → print audit and honeypot results → dashboard http://127.0.0.1:8787
#   HAETAE_LANG=ko sh demo/run.sh shows everything in Korean.
#   with OPENAI_API_KEY (or openai_key.key in the repo root) it also asks one AI question. Clean up: docker rm -f haetae-lab
set -e
cd "$(dirname "$0")/.."
N=haetae-lab
# the key file never goes into the image (.dockerignore); it is passed only as an environment variable at run time
[ -n "$OPENAI_API_KEY" ] || [ ! -r openai_key.key ] || export OPENAI_API_KEY="$(tr -d ' \t\r\n' < openai_key.key)"
x() { docker exec "$@"; }
hr() { printf '\n\033[1m━━ %s ━━\033[0m\n' "$1"; }

hr "1. Build and run the lab"
docker build -q -f Dockerfile.lab -t $N . >/dev/null
docker rm -f $N >/dev/null 2>&1 || true
docker run -d --name $N -p 127.0.0.1:2222:22 -p 127.0.0.1:8787:8787 -e OPENAI_API_KEY -e HAETAE_LANG $N >/dev/null
i=0; until curl -fs http://127.0.0.1:8787/api/status >/dev/null; do
  i=$((i + 1)); [ $i -lt 30 ] || { docker logs $N; exit 1; }; sleep 1
done
if curl -fs http://127.0.0.1:8787/api/status | grep -q '"ai":true'; then echo "Ready (AI available)"
else echo "Ready — AI off: the key did not reach the container. export OPENAI_API_KEY=... and run sh demo/run.sh again"; fi

hr "2. Admin audit: compromised server (HIGH only)"
for t in authlog logins persist cron sudoers "suid /" cpu ports; do
  x -e HAETAE_ROOT=demo/root $N ./haetae --tool $t | grep '^HIGH' | head -2 || true
done | awk -F '\t' '{ printf "  %-5s %-8s %-40s %s\n", $1, $2, $3, $4 }'   # descriptions are not cut (byte cuts break multibyte text)

hr "3. Honeypot: replaying attackers"
x $N sh demo/attack.sh

hr "4. Honeypot: captured sessions"
x $N ./haetae --tool trap_sessions | awk -F '\t' '{ printf "  %-5s %s\n    %s\n", $1, $3, $4 }'
for id in $(x $N ./haetae --tool trap_sessions | cut -f3 | grep -E '^[0-9-]+$'); do
  hr "IOC · $id"
  x $N ./haetae --tool trap_iocs "$id" | awk -F '\t' '{ printf "  %-6s %-45s %s\n", $1, $3, $4 }'
done

if [ -n "$OPENAI_API_KEY" ]; then
  hr "5. AI analysis (OpenAI)"
  printf '%s\n' 'Summarise the signs of compromise on this server together with the attackers caught by the honeypot' '/exit' |
    x -i -e HAETAE_ROOT=demo/root $N ./haetae | awk '/AI analysis|AI 분석 결과/ { f = 1 } f'
else
  hr "5. AI analysis — skipped (no OPENAI_API_KEY)"
fi

hr "Next"
echo "  dashboard     http://127.0.0.1:8787"
echo "  attack it     ssh -p 2222 backup@127.0.0.1   (password backup123)"
echo "  analysis CLI  docker exec -it $N ./haetae"
echo "  clean up      docker rm -f $N"
