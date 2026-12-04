# tool: hash

## Purpose
Detect file changes against a baseline (integrity).

## Input
`hash init <dir>` (user only), `hash check <dir>` (user and AI)

## Behaviour
1. Per file: `open` → `fstat` → `mmap(PROT_READ)` → 64-bit FNV-1a hash → `munmap`. (Not a cryptographic hash; stated as a limit in reports.)
2. Baseline: text file `~/.haetae/baseline_<path hash>.db` (`hash\tsize\tmode\tpath`).
   - `fcntl(F_SETLKW, F_WRLCK)` record lock before writing, `F_RDLCK` before reading.
   - Saved with `mkstemp` → `write` → `fsync` → `rename`.
3. check verdicts: hash changed → `MEDIUM`, mode change adding SUID → `HIGH`, new file → `LOW`, deleted → `LOW`.

## System calls
`open`, `fstat`, `mmap`, `munmap`, `fcntl`, `mkstemp`, `fsync`, `rename`

## Done criteria
- [ ] init, change one file → check reports 1 MEDIUM
- [ ] Two concurrent inits are ordered by the lock
