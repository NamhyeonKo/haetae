# tool: users

## Purpose
Find account misconfigurations: hidden root accounts, system accounts that can log in, accounts without passwords.

## Input
None

## Behaviour
1. Walk accounts with `setpwent` → `getpwent` → `endpwent` (through `sys_path()`, so `HAETAE_ROOT` works).
2. Verdicts:
   - `pw_uid == 0` and the name is not `root` → `HIGH` (hidden root)
   - `pw_uid < 1000` (system account) with a login shell (`/bin/bash`, `/bin/sh`, `/usr/bin/bash`, `/bin/zsh`) → `MEDIUM`
   - Home directory exists (`stat`) and is world-writable → `MEDIUM`
   - Empty password field in `/etc/shadow` (root-only; otherwise an INFO note) → `HIGH`
   - Regular accounts → `INFO` (count only)

## System calls
`setpwent`, `getpwent`, `endpwent`, `stat`, `fopen`/`fgets`

## Done criteria
- [ ] No HIGH on a clean server
- [ ] Demo: the UID 0 account planted in `demo/root/etc/passwd` is HIGH
