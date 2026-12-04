# tool: ports

## Purpose
List listening ports and flag common backdoor ports.

## Input
None

## Behaviour
1. `fopen("/proc/net/tcp")`, `/proc/net/tcp6` → `fgets` line by line.
2. Per line: `local_address` (`hex IP:hex PORT`), only `st` `0A` (LISTEN), `uid`, `inode`.
3. Verdicts:
   - Ports 4444, 1337, 31337, 6666–6669 → `HIGH`
   - `0.0.0.0`/`::` (exposed) + ≥ 1024 + not a well-known service (22, 80, 443, 3306, 5432, 8080 etc.) → `MEDIUM`
   - Otherwise → `INFO`
4. The owning process name comes from the `socket:[inode]` links in `/proc/*/fd`.

## System calls
`fopen`, `fgets`, `sscanf`, `getpwuid`, `opendir`, `readlink`

## Done criteria
- [ ] `nc -l 4444` → HIGH
- [ ] Port 22 (sshd) → INFO
