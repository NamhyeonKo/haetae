# tool: cron
예약 작업은 침해 후 지속(persistence) 수단 1순위.
- 읽는 곳: `/etc/crontab`, `/etc/cron.d/*` (사용자 필드 있음), `/var/spool/cron/crontabs/*` (파일명=사용자, root만 읽기), `/etc/cron.{hourly,daily,weekly,monthly}/*`
- 판정: 명령에 의심 패턴 → HIGH / 실행 파일이 임시폴더 → HIGH / **root 작업이 실행하는 파일이 world-writable → HIGH** (perm 결과와 연결) / cron 파일 자체가 world-writable·root 소유 아님 → HIGH / @reboot → LOW / 최근 7일 바뀐 주기 스크립트 → LOW / 나머지 작업 목록 INFO
- 완료 기준: demo `*/5 * * * * root /opt/backup.sh`(0777) → HIGH, `@reboot curl … | sh` → HIGH
