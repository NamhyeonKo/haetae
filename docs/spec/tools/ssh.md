# tool: ssh
- `sshd_config.d/*.conf` first, then `sshd_config` (Ubuntu includes them at the top, and **the first value wins**)
  - `PermitEmptyPasswords yes` → HIGH, `PermitRootLogin yes` → MEDIUM, `PasswordAuthentication yes` → MEDIUM, non-standard Port → INFO
- Each account's `~/.ssh/authorized_keys{,2}`: key count, comments (user@host), mode, mtime
  - Group/other-writable → HIGH, changed in the last 7 days → MEDIUM (planting a key is the most common attacker move)
- Done: demo `root@kali` key for root → MEDIUM, PermitRootLogin yes → MEDIUM
