# tool: perm

## Purpose
Find world-writable files and directories. A world-writable script lets any user swap in their own code.

## Input
`perm <absolute directory path>`

## Behaviour
1. Recursive walk + `lstat`.
2. Verdicts:
   - Regular file with `S_IWOTH` + an execute bit (`S_IXUSR|S_IXGRP|S_IXOTH`) → `HIGH`
   - Regular file with `S_IWOTH` → `MEDIUM`
   - Directory with `S_IWOTH` and no sticky bit (`S_ISVTX`) → `MEDIUM` (sticky ones like `/tmp` are skipped)
   - Mode `0777` → "777" stated in the description
3. The description ends with a fix such as `fix: chmod o-w <path>` (basis for the harness FIX proposal).

## System calls
`opendir`, `readdir`, `lstat`, `getpwuid`

## Done criteria
- [ ] The demo 777 script → HIGH
- [ ] `/tmp` is sticky, so not reported
