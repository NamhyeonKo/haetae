#!/bin/sh
# Dockerfile.lab의 CMD: syslog → sshd → haetaed → 분석 API(대시보드용)
cd /opt/haetae
rsyslogd 2>/dev/null || true
if [ -n "$OPENAI_API_KEY" ]; then                  # 실행 시 받은 키를 trap(backup)이 읽을 수 있게
  printf '%s\n' "$OPENAI_API_KEY" > /usr/local/bin/openai_key.key
  chown root:backup /usr/local/bin/openai_key.key && chmod 640 /usr/local/bin/openai_key.key
fi
mkdir -p /run/sshd && /usr/sbin/sshd
./haetaed
echo "lab ready: ssh -p 2222 backup@127.0.0.1 (backup123), dashboard API :8787"
HAETAE_BIND=0.0.0.0 exec ./haetae --serve 8787
