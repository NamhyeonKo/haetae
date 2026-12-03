#!/bin/sh
# make trap-uninstall — lab/install.sh가 바꾼 것을 되돌린다 (root).
#   --purge   수집한 이벤트·세션(/var/lib/haetae)까지 삭제 (기본은 보존)
set -e
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "root로 실행하세요: sudo make trap-uninstall"; exit 1; }
PURGE=0; [ "${1:-}" = --purge ] && PURGE=1
BASE=/var/lib/haetae
TRAP=/usr/local/bin/haetae-trap

# 1. 데몬 종료 (pid 파일 락의 주인)
[ -f $BASE/haetaed.pid ] && kill -TERM "$(cat $BASE/haetaed.pid)" 2>/dev/null || true

# 2. sshd 설정에서 미끼 블록 제거 → 설정 검사 후 재시작
if grep -q '# haetae-trap begin' /etc/ssh/sshd_config; then
  sed -i '/# haetae-trap begin/,/# haetae-trap end/d' /etc/ssh/sshd_config
fi
rm -f /etc/haetae-banner
sshd -t
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then systemctl restart ssh
elif pidof sshd >/dev/null; then kill -HUP $(pidof sshd | tr ' ' '\n' | head -1) 2>/dev/null || true; fi

# 3. 미끼 계정: Ubuntu 기본 시스템 계정 backup(uid < 1000)이면 원래대로, 직접 만든 계정이면 삭제
if id backup >/dev/null 2>&1; then
  if [ "$(id -u backup)" -lt 1000 ]; then
    usermod -s /usr/sbin/nologin -d /var/backups backup && passwd -l backup >/dev/null
    rm -rf /home/backup
  else
    userdel -r backup 2>/dev/null || userdel backup
  fi
fi
sed -i "\\#^$TRAP\$#d" /etc/shells

# 4. 빵부스러기 계정 (install.sh --demo가 만든 경우만)
[ -f /home/web/.haetae-breadcrumb ] && userdel -r web 2>/dev/null || true
rm -f lab/id_backup

# 5. 실행파일·키
rm -f "$TRAP" /usr/local/bin/llm_helper /usr/local/bin/openai_key.key
[ $PURGE = 1 ] && rm -rf "$BASE" && echo "삭제: $BASE"
echo "haetae-trap 제거 완료"
[ $PURGE = 0 ] && echo "수집 데이터는 남겨 둠: $BASE (지우려면 --purge)"
exit 0
