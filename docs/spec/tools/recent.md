# tool: recent
The basic "what changed when" timeline of an investigation.
- `recent [hours=24] [dir]`. Without dir: `/etc /usr/bin /usr/sbin /usr/local/{bin,sbin} /root /home /tmp /var/tmp /dev/shm /opt`
- Sorted by the later of mtime (content change) and ctime (metadata change, which users cannot set back); newest 40
- **ctime more than a day after mtime, and recent → MEDIUM "possible timestamp tampering"** (the trace of `touch -d` setting only mtime back)
- Executables in temp folders → HIGH, `/etc`, bin, lib → MEDIUM, homes → LOW. Haetae's own `~/.haetae` is excluded
