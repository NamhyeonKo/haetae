#!/bin/sh
# make trap-uninstall — reverts what lab/install.sh changed (root).
#   --purge   also delete collected events and sessions (/var/lib/haetae); kept by default
set -e
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run as root: sudo make trap-uninstall"; exit 1; }
PURGE=0; [ "${1:-}" = --purge ] && PURGE=1
BASE=/var/lib/haetae
TRAP=/usr/local/bin/haetae-trap

# 1. stop the daemon (owner of the pid file lock)
[ -f $BASE/haetaed.pid ] && kill -TERM "$(cat $BASE/haetaed.pid)" 2>/dev/null || true

# 2. remove the decoy block from sshd config → check config, then restart
if grep -q '# haetae-trap begin' /etc/ssh/sshd_config; then
  sed -i '/# haetae-trap begin/,/# haetae-trap end/d' /etc/ssh/sshd_config
fi
rm -f /etc/haetae-banner
sshd -t
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then systemctl restart ssh
elif pidof sshd >/dev/null; then kill -HUP $(pidof sshd | tr ' ' '\n' | head -1) 2>/dev/null || true; fi

# 3. decoy account: restore Ubuntu's system account backup (uid < 1000), delete it if we created it
if id backup >/dev/null 2>&1; then
  if [ "$(id -u backup)" -lt 1000 ]; then
    usermod -s /usr/sbin/nologin -d /var/backups backup && passwd -l backup >/dev/null
    rm -rf /home/backup
  else
    userdel -r backup 2>/dev/null || userdel backup
  fi
fi
sed -i "\\#^$TRAP\$#d" /etc/shells

# 4. breadcrumb account (only if install.sh --demo created it)
[ -f /home/web/.haetae-breadcrumb ] && userdel -r web 2>/dev/null || true
rm -f lab/id_backup

# 5. remove the decoy shell and helper/key files left by earlier installs
rm -f "$TRAP" /usr/local/bin/llm_helper /usr/local/bin/openai_key.key
[ $PURGE = 1 ] && rm -rf "$BASE" && echo "deleted: $BASE"
echo "haetae-trap removed"
[ $PURGE = 0 ] && echo "collected data kept: $BASE (use --purge to delete)"
exit 0
