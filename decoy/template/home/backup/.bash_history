cd app
vim .env
sudo systemctl restart webapp
mysql -h 10.0.3.21 -u app -p appdb
./backup.sh
ls -la /var/backups
tail -f /var/log/backup.log
exit
