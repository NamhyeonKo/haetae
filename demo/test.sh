#!/bin/sh
# make test — demo-env가 심은 문제를 각 도구가 잡는지 확인 (기대 위험도 이상이면 ok)
cd "$(dirname "$0")/.."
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
check() {  # 도구 위험도
  if echo "$out" | grep -qE "^($2) +$1 "; then echo "ok   $1 ($2)"; else echo "FAIL $1 ($2)"; fail=1; fi
}
NET="ports conns"
command -v nc >/dev/null || { NET=""; echo "skip ports conns (nc 없음: sudo apt install netcat-openbsd)"; }   # demo-env가 포트 시나리오를 건너뜀
for t in suid perm users authlog procs cpu $NET cron persist sudoers recent; do check $t HIGH; done
check logins "HIGH|MEDIUM"
check ssh "HIGH|MEDIUM"
[ $fail -eq 0 ] || { echo "$out"; exit 1; }
sh demo/exception.sh test
sh demo/trap_test.sh
