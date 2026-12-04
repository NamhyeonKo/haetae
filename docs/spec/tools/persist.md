# tool: persist
Persistence outside cron.
- `/etc/ld.so.preload` has content → HIGH (a library injected into every program, a rootkit sign)
- `/etc/rc.local`: suspicious pattern HIGH, any commands LOW
- **Regular files** in `/etc/systemd/system/*.service` (package services live under /lib; only links here): suspicious pattern or world-writable → HIGH, ExecStart in a temp folder → HIGH, changed in the last 7 days → MEDIUM, otherwise INFO
- Shell init: `/etc/profile`, `/etc/bash.bashrc`, `/etc/environment`, `/etc/profile.d/*`, and each account's `.bashrc .profile .bash_profile .bash_login` → HIGH on a suspicious pattern or world-writable
- Done: demo ld.so.preload, `/dev/tcp` reverse-shell service, `curl | sh` in alice's `.bashrc` → HIGH
