#!/bin/sh
# make demo-clean — demo-env가 만든 파일과 백그라운드 프로세스 제거
cd "$(dirname "$0")"
[ -f .pids ] && xargs kill 2>/dev/null < .pids
sudo -n rm -rf root 2>/dev/null || rm -rf root
rm -f mkwtmp .pids
echo "demo-clean 완료"
