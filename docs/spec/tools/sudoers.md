# tool: sudoers
- `/etc/sudoers`, `/etc/sudoers.d/*` (names with `.` or `~` ignored, as sudo does). Root-only, so a normal user gets an INFO note
- Verdicts: file group/other-writable or not owned by root → HIGH / `NOPASSWD: ALL` → HIGH / NOPASSWD + a shell-escape command (find, vi, less, awk, python, tar, env… GTFOBins) → HIGH / other NOPASSWD → MEDIUM / `Defaults !authenticate` → HIGH / password-protected ALL rights (except root and %sudo) → LOW
- Done: demo `backup … NOPASSWD: /usr/bin/find` HIGH, `deploy … NOPASSWD: ALL` HIGH
