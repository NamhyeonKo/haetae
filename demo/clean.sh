#!/bin/sh
# make demo-clean — removes the files and background processes demo-env created
cd "$(dirname "$0")"
[ -f .pids ] && xargs kill 2>/dev/null < .pids
sudo -n rm -rf root 2>/dev/null || rm -rf root
rm -f mkwtmp .pids
echo "demo-clean done"
