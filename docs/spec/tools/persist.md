# tool: persist
cron 외의 지속 수단.
- `/etc/ld.so.preload` 내용 있음 → HIGH (모든 프로그램에 라이브러리 주입, 루트킷 신호)
- `/etc/rc.local`: 의심 패턴 HIGH, 명령이 있으면 LOW
- `/etc/systemd/system/*.service` 중 **일반 파일**(패키지 서비스는 /lib에 있고 여기는 링크): 의심 패턴·world-writable → HIGH, ExecStart가 임시폴더 → HIGH, 최근 7일 → MEDIUM, 그 외 INFO
- 쉘 초기화: `/etc/profile`, `/etc/bash.bashrc`, `/etc/environment`, `/etc/profile.d/*`, 계정별 `.bashrc .profile .bash_profile .bash_login` → 의심 패턴·world-writable이면 HIGH
- 완료 기준: demo ld.so.preload, `/dev/tcp` 리버스 쉘 서비스, alice `.bashrc`의 `curl | sh` → HIGH
