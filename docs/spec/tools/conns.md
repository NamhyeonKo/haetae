# tool: conns
Finds reverse shells and C2 traffic among ESTABLISHED TCP connections (`ports` sees only LISTEN).
- `/proc/net/tcp{,6}` state 01; socket inode → process via the `socket:[inode]` links in `/proc/*/fd` (net.c, scanned once into a table)
- Verdicts: backdoor port (4444 etc.) → HIGH / shell or interpreter (sh, bash, nc, python…) connected outward → HIGH (reverse shell) / deleted or temp-folder executable talking → HIGH / shell holding a local socket → MEDIUM / other outside connections INFO; ordinary local connections counted only
- Inbound vs outbound: if the local port is one of our LISTEN ports, it is inbound
- Done: demo `nc -d 127.0.0.1 4444` → HIGH + `fix: kill <pid>`
