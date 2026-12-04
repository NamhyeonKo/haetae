#!/bin/sh
# make test — checks that each tool catches the problems planted by demo-env (ok if at or above the expected risk level)
cd "$(dirname "$0")/.."
export HAETAE_LANG=en   # tests read English output; the Korean check below sets ko explicitly
cmds='/suid demo
/perm demo
/users
/authlog
/logins
/procs
/cpu
/ports
/conns
/cron
/persist
/ssh
/sudoers
/recent
/exit'
out=$(printf '%s\n' "$cmds" | HAETAE_ROOT=demo/root ./haetae 2>&1)
fail=0
check() {  # tool level
  if echo "$out" | grep -qE "^($2) +$1 "; then echo "ok   $1 ($2)"; else echo "FAIL $1 ($2)"; fail=1; fi
}
NET="ports conns"
command -v nc >/dev/null || { NET=""; echo "skip ports conns (no nc: sudo apt install netcat-openbsd)"; }   # demo-env skips the port scenario
for t in suid perm users authlog procs cpu $NET cron persist sudoers recent; do check $t HIGH; done
check logins "HIGH|MEDIUM"
check ssh "HIGH|MEDIUM"
[ $fail -eq 0 ] || { echo "$out"; exit 1; }
tsv=$(HAETAE_ROOT=demo/root ./haetae --tool users) || exit 1
printf '%s\n' "$tsv" | awk -F '\t' '
  NF != 4 || $1 !~ /^(HIGH|MEDIUM|LOW|INFO)$/ || $2 != "users" { bad = 1 }
  $1 == "HIGH" { high = 1 }
  END { exit(bad || !high) }
' || exit 1
echo "ok   single run: stdout is TSV only"
tsv=$(HAETAE_ROOT=demo/root ./haetae --tool procs) || exit 1
printf '%s\n' "$tsv" | grep -q 'data source: /proc of the current environment' || exit 1
echo "ok   single run: demo mode notes the /proc source"
HAETAE_LANG=ko HAETAE_ROOT=demo/root ./haetae --tool sudoers | grep -q '비밀번호 없이' || { echo "FAIL Korean messages (HAETAE_LANG=ko)"; exit 1; }
LANG=ko_KR.UTF-8 HAETAE_LANG= HAETAE_ROOT=demo/root ./haetae --tool sudoers | grep -q '비밀번호 없이' || { echo "FAIL Korean from LANG=ko_KR"; exit 1; }
echo "ok   Korean messages with HAETAE_LANG=ko or LANG=ko_KR"
if command -v curl >/dev/null; then   # --serve trust boundary: blocks CSRF and DNS rebinding, serves the dashboard
  HAETAE_WEB=frontend ./haetae --serve 18787 >/dev/null 2>&1 & sp=$!
  sleep 0.5; u=http://127.0.0.1:18787
  code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
  [ "$(code $u/api/status)" = 200 ] &&
  [ "$(code -H 'Host: evil.example:18787' $u/api/status)" = 403 ] &&
  [ "$(code -H 'Content-Type: text/plain' -d '{"tool":"users"}' $u/api/run)" = 415 ] &&
  [ "$(code -H 'Content-Type: application/json' -d '{"tool":"nosuch"}' $u/api/run)" = 400 ] &&
  [ "$(code $u/)" = 200 ] && [ "$(code $u/../Makefile)" != 200 ] || { kill $sp; echo "FAIL --serve header checks"; exit 1; }
  kill $sp
  echo "ok   --serve: foreign Host 403, text/plain POST 415, serves the dashboard"
else
  echo "skip --serve checks (no curl)"
fi
sh demo/trap_test.sh
