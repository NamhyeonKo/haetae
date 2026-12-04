# tool: logins
Login records that survive auth.log rotation or deletion.
- Read `/var/log/wtmp` **backwards** in `struct utmp`-sized `lseek`+`read` steps (newest records are last). `USER_PROCESS` only, last N hours (default 168), at most 30
  - Remote root login (ut_host set) → MEDIUM, others INFO
- `/var/log/btmp` (failures, root-only): 20+ from one IP → MEDIUM
- Demo: `demo/mkwtmp.c` builds a fake wtmp (deploy and root logging in from 203.0.113.7)
