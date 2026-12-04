# tool: suid

## Purpose
Find files with the SUID/SGID bit and flag those outside a known-good list. (A SUID shell copy is the classic privilege-escalation backdoor.)

## Input
`suid <absolute directory path>`

## Behaviour
1. Recursive walk with `opendir`/`readdir`, `lstat` on each entry.
2. A regular file with `st_mode & S_ISUID` or `S_ISGID` is a candidate.
3. Verdicts:
   - Known-good list (`/usr/bin/passwd`, `/usr/bin/sudo`, `/usr/bin/su`, `/usr/bin/mount`, `/usr/bin/umount`, `/usr/bin/chsh`, `/usr/bin/chfn`, `/usr/bin/newgrp`, `/usr/bin/gpasswd`, …) → `INFO`
   - Not listed + owned by root + SUID → `HIGH`
   - Not listed + under `/tmp`, `/var/tmp`, `/dev/shm`, `/home` → `HIGH`
   - Otherwise → `MEDIUM`
4. Description includes the octal mode, owner (`getpwuid`) and mtime (`strftime`).

## System calls
`opendir`, `readdir`, `closedir`, `lstat`, `getpwuid`, `localtime`, `strftime`

## Done criteria
- [ ] In `/usr/bin`, passwd and sudo come out as INFO
- [ ] The SUID bash copy in the demo folder is HIGH
- [ ] Unreadable directories are skipped (`EACCES`) and the walk continues
