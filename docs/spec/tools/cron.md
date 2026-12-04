# tool: cron
Scheduled jobs are the top persistence method after a breach.
- Reads `/etc/crontab`, `/etc/cron.d/*` (with a user field), `/var/spool/cron/crontabs/*` (file name = user, root-only), `/etc/cron.{hourly,daily,weekly,monthly}/*`
- Verdicts: suspicious pattern in the command → HIGH / executable in a temp folder → HIGH / **file run by a root job is world-writable → HIGH** (links to perm) / cron file itself world-writable or not owned by root → HIGH / @reboot → LOW / periodic script changed in the last 7 days → LOW / other jobs listed as INFO
- Done: demo `*/5 * * * * root /opt/backup.sh` (0777) → HIGH, `@reboot curl … | sh` → HIGH
