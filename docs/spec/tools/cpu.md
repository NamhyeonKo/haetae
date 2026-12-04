# tool: cpu
The most common way a breached server is monetised: a coin miner.
- Read utime+stime from `/proc/<pid>/stat` **twice, 0.5 s apart**, for instant usage (`sysconf(_SC_CLK_TCK)`); top 5
- ≥ 80% + (miner name such as xmrig, kdevtmpfsi, kinsing… or a deleted/temp-folder executable) → HIGH, ≥ 80% → MEDIUM, others INFO
- `/proc/loadavg` and core count as INFO
- Done: demo `/tmp/.kdevtmpfsi` (a copy of yes, deleted after start) → HIGH
