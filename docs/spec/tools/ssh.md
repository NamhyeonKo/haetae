# tool: ssh
- `sshd_config.d/*.conf` 먼저, 그다음 `sshd_config` (Ubuntu는 맨 위에서 Include, **첫 값이 이긴다**)
  - `PermitEmptyPasswords yes` → HIGH, `PermitRootLogin yes` → MEDIUM, `PasswordAuthentication yes` → MEDIUM, 비표준 Port → INFO
- 계정별 `~/.ssh/authorized_keys{,2}`: 키 개수·주석(user@host)·모드·수정시각
  - 그룹/기타 쓰기 가능 → HIGH, 최근 7일 변경 → MEDIUM (공격자가 키를 심는 가장 흔한 수단)
- 완료 기준: demo root의 `root@kali` 키 → MEDIUM, PermitRootLogin yes → MEDIUM
