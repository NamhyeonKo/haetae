# tool: authlog

## Purpose
Spot brute force and "many failures, then success" (a likely break-in) in the SSH auth log.

## Input
`authlog [hours]` (default 24, 1–168). Log path from `--log`, default `/var/log/auth.log`.

## Behaviour
1. `open` → `fstat` for the size → `lseek` to at most 2 MB before the end, then `read` (large logs).
2. Parse line by line. Patterns:
   - `Failed password for (invalid user )?<user> from <ip>`
   - `Accepted (password|publickey) for <user> from <ip>`
3. Timestamps: Ubuntu 24.04 rsyslog may write **RFC 3339** (`2026-12-01T10:00:00.123456+09:00`) or the old format (`Dec  1 10:00:00`) → **both supported**. Reference time is `time()`.
4. Per-IP totals:
   - ≥ 20 failures → `MEDIUM` (brute force)
   - ≥ 5 failures **then a success from the same IP** → `HIGH`
   - Many invalid-user attempts → top 3 account names in the description
5. Without permission (`EACCES`) → `INFO ... permission denied (use sudo or --log)`.

## System calls
`open`, `fstat`, `lseek`, `read`, `close`, `time`, `mktime`/`strptime`

## Done criteria
- [ ] Demo log (50 failures + 1 success) → 1 HIGH
- [ ] Both timestamp formats parse
- [ ] Under 1 s even on a 100 MB log (reads only the last 2 MB)
