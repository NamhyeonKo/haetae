#!/bin/sh
# CMD of Dockerfile.lab: syslog → sshd → haetaed → plant demo problems → analysis API + dashboard
cd /opt/haetae
# the API key is passed only to the final analysis API and its child helper.
(
  unset OPENAI_API_KEY
  rsyslogd 2>/dev/null || true
  mkdir -p /run/sshd && /usr/sbin/sshd
  ./haetaed
  sh demo/setup.sh >/dev/null
)
echo "lab ready: dashboard http://127.0.0.1:8787 · ssh -p 2222 backup@127.0.0.1 (backup123)"
# audit tools look at the fake root (demo/root). Honeypot data is the real /var/lib/haetae.
HAETAE_ROOT=demo/root HAETAE_BIND=0.0.0.0 exec ./haetae --serve 8787
