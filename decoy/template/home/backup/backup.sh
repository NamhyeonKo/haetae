#!/bin/bash
# nightly DB backup (cron 02:30). TODO: move password to ~/.my.cnf
set -e
DATE=$(date +%F)
mysqldump -h 10.0.3.21 -u app --password="$(grep DB_PASSWORD ~/app/.env | cut -d= -f2)" appdb | gzip > /var/backups/appdb-$DATE.sql.gz
find /var/backups -name 'appdb-*.sql.gz' -mtime +14 -delete
