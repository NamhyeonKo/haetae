# tool: procs

## Purpose
Spot common traces of malicious processes: binaries deleted after start, processes run from temp folders.

## Input
None

## Behaviour
1. `opendir("/proc")`, numeric names only as PIDs.
2. `readlink("/proc/<pid>/exe")`:
   - Ends in ` (deleted)` → `HIGH` (running binary was deleted)
   - Starts with `/tmp/`, `/var/tmp/`, `/dev/shm/` → `HIGH`
   - `EACCES` (another user's process, not root) → skipped, with `INFO N processes skipped` at the end
3. Description: pid, executable path, command line (`/proc/<pid>/cmdline`, NULs as spaces), owner (`stat` on `/proc/<pid>` → `getpwuid`).

## System calls
`opendir`, `readdir`, `readlink`, `open`, `read`, `stat`, `getpwuid`

## Done criteria
- [ ] Demo: a sleep copied to `/tmp`, started, then deleted → 2 HIGH (deleted + run from /tmp)
- [ ] Running as a normal user does not die on permission errors
